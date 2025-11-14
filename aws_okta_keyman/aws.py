#
# Credits: Portions of this code were copied/modified from
# https://github.com/ThoughtWorksInc/aws_role_credentials
#
# Copyright (c) 2015, Peter Gillard-Moss
# All rights reserved.
# Permission to use, copy, modify, and/or distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
"""
AWS Session and Credential classes; how we record the creds and how we talk
to AWS to get them.
"""
import configparser
import datetime
import json
import logging
import os
import re

import boto3
import botocore
import bs4
import requests

from aws_okta_keyman.aws_saml import SamlAssertion

LOG = logging.getLogger(__name__)


class InvalidSaml(BaseException):
    """Raised when the SAML Assertion is invalid for some reason."""


class MultipleRoles(BaseException):
    """Raised when AWS offers multiple roles."""


class Credentials:
    """Simple AWS Credentials Profile representation.

    This object reads in an Amazon ~/.aws/credentials file, and then allows you
    to write out credentials into different Profile sections.
    """

    def __init__(self, filename):
        self.filename = filename

    def _add_profile(self, name, profile):
        """Do all the heavy lifting to write the profile out to disk."""
        config = configparser.ConfigParser(interpolation=None)
        try:
            config.read_file(open(self.filename))
        except OSError:
            LOG.debug(f"Unable to open {self.filename}")

        if not config.has_section(name):
            config.add_section(name)

        [(config.set(name, k, v)) for k, v in profile.items()]
        with open(self.filename, "w+") as configfile:
            os.chmod(self.filename, 0o600)
            config.write(configfile)

    def add_profile(self, name, region, creds):
        """Write out a set of AWS Credentials to disk.

        args:
            name: The profile name to write to
            region: The region to use as the default region for this profile
            creds: AWS creds dict
        """
        name = str(name)
        self._add_profile(
            name,
            {
                "output": "json",
                "region": str(region),
                "aws_access_key_id": str(creds["AccessKeyId"]),
                "aws_secret_access_key": str(creds["SecretAccessKey"]),
                "aws_security_token": str(creds["SessionToken"]),
                "aws_session_token": str(creds["SessionToken"]),
            },
        )

        LOG.info(
            'Wrote profile "{name}" to {file} 💾'.format(
                name=name,
                file=self.filename,
            ),
        )


class Session:
    """Amazon Federated Session Generator.

    This class is used to contact Amazon with a specific SAML Assertion and
    get back a set of temporary Federated credentials. These credentials are
    written to disk (using the Credentials object above).

    This object is meant to be used once -- as SAML Assertions are one-time-use
    objects.
    """

    def __init__(self, assertion, credential_path='~/.aws', profile=
        'default', region='us-east-1', role=None, session_duration=None):
        """Initialize the Session with SAML assertion and configuration."""
        self.assertion = assertion
        self.credential_path = os.path.expanduser(credential_path)
        self.profile = profile
        self.region = region
        self.role = role
        self.session_duration = session_duration or 3600
        self.credentials = None
        self.expiration = None
        self.account_name_map = None

    @property
    def is_valid(self):
        """Return True if the Session is still valid.

        Returns:
            Bool
        """
        if not self.expiration:
            return False
        return datetime.datetime.now(datetime.timezone.utc) < self.expiration

    def available_roles(self):
        """Return the roles available from AWS.

        Returns: Tuple, list of roles as dicts and a bool that is true when
        multiple accounts were found
        """
        roles = []
        multiple_accounts = False
        account_ids = set()

        for attr in self.assertion.attributes:
            if attr.name == 'https://aws.amazon.com/SAML/Attributes/Role':
                for value in attr.values:
                    role_arn, principal_arn = value.split(',')
                    role = {
                        'role': role_arn.strip(),
                        'principal': principal_arn.strip(),
                        'account': role_arn.split(':')[4]
                    }
                    roles.append(role)
                    account_ids.add(role['account'])

        multiple_accounts = len(account_ids) > 1
        return roles, multiple_accounts

    def assume_role(self, print_only=False):
        """Use the SAML Assertion to actually get the credentials.

        Uses the supplied (one time use!) SAML Assertion to go out to Amazon
        and get back a set of temporary credentials. These are written out to
        disk and can be used for an hour before they need to be replaced.
        """
        roles, _ = self.available_roles()
        if not roles:
            raise InvalidSaml("No roles found in SAML assertion")

        if not self.role and len(roles) > 1:
            raise MultipleRoles("Multiple roles available, please specify one")

        role_to_assume = self.role if self.role else roles[0]
        if isinstance(role_to_assume, dict):
            role_arn = role_to_assume['role']
            principal_arn = role_to_assume['principal']
        else:
            role_arn = role_to_assume
            principal_arn = next(r['principal'] for r in roles if r['role'] == role_arn)

        client = boto3.client('sts', region_name=self.region)
        response = client.assume_role_with_saml(
            RoleArn=role_arn,
            PrincipalArn=principal_arn,
            SAMLAssertion=self.assertion.xml_string,
            DurationSeconds=self.session_duration
        )

        self.credentials = response['Credentials']
        self.expiration = self.credentials['Expiration']

        if print_only:
            self._print_creds()
        else:
            self._write()

    def _write(self):
        """Write out our secrets to the Credentials object."""
        if not os.path.exists(self.credential_path):
            os.makedirs(self.credential_path, mode=0o700)

        cred_file = os.path.join(self.credential_path, 'credentials')
        creds = Credentials(cred_file)
        creds.add_profile(self.profile, self.region, self.credentials)

    def _print_creds(self):
        """Print out the retrieved credentials to the screen"""
        print("AWS_ACCESS_KEY_ID={}".format(self.credentials['AccessKeyId']))
        print("AWS_SECRET_ACCESS_KEY={}".format(self.credentials['SecretAccessKey']))
        print("AWS_SESSION_TOKEN={}".format(self.credentials['SessionToken']))
        print("AWS_SECURITY_TOKEN={}".format(self.credentials['SessionToken']))

    def generate_aws_console_url(self, issuer):
        """Generate a URL for logging into the AWS console with the current
        session key

        Returns: string URL for console login
        """
        if not self.credentials:
            raise ValueError("No credentials available")

        signin_url = "https://signin.aws.amazon.com/federation"
        session = {
            'sessionId': self.credentials['AccessKeyId'],
            'sessionKey': self.credentials['SecretAccessKey'],
            'sessionToken': self.credentials['SessionToken']
        }
        params = {
            'Action': 'getSigninToken',
            'Session': json.dumps(session)
        }
        response = requests.get(signin_url, params=params)
        signin_token = response.json()['SigninToken']

        login_params = {
            'Action': 'login',
            'Issuer': issuer,
            'Destination': 'https://console.aws.amazon.com/',
            'SigninToken': signin_token
        }
        return f"{signin_url}?{requests.compat.urlencode(login_params)}"

    def export_creds_to_var_string(self):
        """Export the current credentials as environment variables"""
        if not self.credentials:
            raise ValueError("No credentials available")

        return (
            f"export AWS_ACCESS_KEY_ID='{self.credentials['AccessKeyId']}'\n"
            f"export AWS_SECRET_ACCESS_KEY='{self.credentials['SecretAccessKey']}'\n"
            f"export AWS_SESSION_TOKEN='{self.credentials['SessionToken']}'\n"
            f"export AWS_SECURITY_TOKEN='{self.credentials['SessionToken']}'"
        )

    def account_ids_to_names(self, roles):
        """Turn account IDs into user-friendly names

        args:
            roles: Dict of the roles from AWS to get the account names for

        Returns: Dict of account names and role names for user selection
        """
        if not self.account_name_map:
            self.account_name_map = self.get_account_name_map()

        result = {}
        for role in roles:
            account_id = role['account']
            role_name = role['role'].split('/')[-1]
            account_name = self.account_name_map.get(account_id, account_id)
            result[f"{account_name} - {role_name}"] = role

        return result

    def get_account_name_map(self):
        """Get the friendly to ID mappings from AWS via hacktastic HTML

        Returns: Dict of account numbers with names
        """
        if not self.assertion:
            raise ValueError("No SAML assertion available")

        response = requests.post(
            'https://signin.aws.amazon.com/saml',
            data={'SAMLResponse': self.assertion.xml_string},
            allow_redirects=False
        )
        return self.account_names_from_html(response.text)

    @staticmethod
    def account_names_from_html(html):
        """Parse the AWS SAML login page HTML for account numbers and names

        Returns: Dict of the account numbers and names
        """
        account_map = {}
        soup = bs4.BeautifulSoup(html, 'html.parser')
        account_divs = soup.find_all('div', class_='saml-account-name')

        for div in account_divs:
            account_id = div.find_next_sibling('div', class_='saml-account-id').text.strip()
            account_name = div.text.strip()
            account_map[account_id] = account_name

        return account_map
