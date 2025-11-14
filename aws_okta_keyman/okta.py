#
# Credits: Portions of this code were copied/modified from
# https://github.com/ThoughtWorksInc/oktaauth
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
"""This contains the Okta client code."""
import logging
import time
import webbrowser
from multiprocessing import Process

import requests

from aws_okta_keyman import duo
from aws_okta_keyman.metadata import __version__

LOG = logging.getLogger(__name__)

BASE_URL = "https://{organization}.okta.com"
PREVIEW_BASE_URL = "https://{organization}.oktapreview.com"


class UnknownError(Exception):
    """Some Expected Return Was Received."""


class EmptyInput(BaseException):
    """Invalid Input - Empty String Detected."""


class InvalidPassword(BaseException):
    """Invalid Password."""


class ReauthNeeded(BaseException):
    """Raised when the SAML Assertion is invalid and we need to reauth."""

    def __init__(self, state_token=None):
        self.state_token = state_token
        super().__init__()


class PasscodeRequired(BaseException):
    """A 2FA Passcode Must Be Entered."""

    def __init__(self, fid, state_token, provider):
        self.fid = fid
        self.state_token = state_token
        self.provider = provider
        super().__init__()


class AnswerRequired(BaseException):
    """A 2FA Passcode Must Be Entered."""

    def __init__(self, factor, state_token):
        self.factor = factor
        self.state_token = state_token
        super().__init__()


class OktaVerifyRequired(BaseException):
    """OktaVerify Authentication Is Required."""


class Okta:
    """Base Okta Login Object with MFA handling.

    This base login object handles connecting to Okta, authenticating a user,
    and optionally triggering MFA Authentication. No application specific logic
    is here, just the initial authentication and creation of a
    cookie-authenticated requests.Session() object.

    See OktaSaml for a more useful object.
    """

    def __init__(self, organization, username, password, duo_factor=None,
                 oktapreview=False):
        """Initialize Okta client with credentials and settings."""
        self.organization = organization
        self.username = username
        self.password = password
        self.duo_factor = duo_factor
        self.oktapreview = oktapreview
        self.session = requests.Session()
        self.session.headers.update({
            'Accept': 'application/json',
            'Content-Type': 'application/json',
            'User-Agent': f'aws-okta-keyman/{__version__}'
        })

        if oktapreview:
            self.base_url = PREVIEW_BASE_URL.format(organization=organization)
        else:
            self.base_url = BASE_URL.format(organization=organization)

    def _request(self, path, data=None):
        """Make Okta API calls."""
        url = f"{self.base_url}{path}"
        try:
            if data:
                response = self.session.post(url, json=data)
            else:
                response = self.session.get(url)
            response.raise_for_status()
            return response.json()
        except requests.exceptions.HTTPError as err:
            LOG.error("HTTP error during request: %s", err)
            raise
        except ValueError as err:
            LOG.error("JSON decode error: %s", err)
            raise UnknownError("Invalid JSON response from Okta")

    def set_token(self, ret):
        """Parse auth response and store session token."""
        if 'sessionToken' not in ret:
            raise UnknownError("No sessionToken in response")
        self.session_token = ret['sessionToken']

    def validate_mfa(self, fid, state_token, passcode):
        """Validate an Okta user with Passcode-based MFA."""
        data = {
            'stateToken': state_token,
            'passCode': passcode,
        }
        ret = self._request(f'/api/v1/authn/factors/{fid}/verify', data)
        if 'status' in ret and ret['status'] == 'SUCCESS':
            self.set_token(ret)
            return True
        return False

    def validate_answer(self, fid, state_token, answer):
        """Validate an Okta user with Question-based MFA."""
        data = {
            'stateToken': state_token,
            'answer': answer,
        }
        ret = self._request(f'/api/v1/authn/factors/{fid}/verify', data)
        if 'status' in ret and ret['status'] == 'SUCCESS':
            self.set_token(ret)
            return True
        return False

    def send_user_response(self, fid, state_token, user_response, resp_type):
        """Call Okta with a factor response and verify it."""
        data = {
            'stateToken': state_token,
            resp_type: user_response,
        }
        return self._request(f'/api/v1/authn/factors/{fid}/verify', data)

    def okta_verify(self, fid, state_token):
        """Trigger an Okta Push Verification and waits."""
        data = {
            'stateToken': state_token,
        }
        ret = self._request(f'/api/v1/authn/factors/{fid}/verify', data)
        return self.mfa_wait_loop(ret, data)

    def duo_auth(self, fid, state_token, passcode=None):
        """Trigger a Duo Auth request."""
        data = {
            'stateToken': state_token,
        }
        if passcode:
            data['passCode'] = passcode

        ret = self._request(f'/api/v1/authn/factors/{fid}/verify', data)
        if 'factorResult' in ret and ret['factorResult'] == 'WAITING':
            verification = ret['_embedded']['factor']['_embedded']['verification']
            host = verification['host']
            signature = verification['signature']
            duo_client = duo.Duo(host, signature)
            auth = duo_client.authenticate(self.duo_factor, passcode)
            return self.mfa_callback(auth, verification, state_token)
        return ret

    def mfa_wait_loop(self, ret, data, sleep=2):
        """Wait loop that keeps checking Okta for MFA status."""
        while 'factorResult' in ret and ret['factorResult'] == 'WAITING':
            time.sleep(sleep)
            ret = self._request(ret['_links']['next']['href'], data)
        if 'status' in ret and ret['status'] == 'SUCCESS':
            self.set_token(ret)
            return ret
        return None

    def auth(self, state_token=None):
        """Perform an initial authentication against Okta."""
        if state_token:
            data = {'stateToken': state_token}
        else:
            data = {
                'username': self.username,
                'password': self.password,
            }

        ret = self._request('/api/v1/authn', data)

        if 'status' in ret:
            if ret['status'] == 'SUCCESS':
                self.set_token(ret)
                return True
            elif ret['status'] == 'MFA_REQUIRED':
                return self.handle_mfa_response(ret)
            elif ret['status'] == 'MFA_ENROLL':
                raise UnknownError("MFA enrollment required")
            elif ret['status'] == 'LOCKED_OUT':
                raise InvalidPassword("Account locked")
            elif ret['status'] == 'PASSWORD_EXPIRED':
                raise InvalidPassword("Password expired")
            elif ret['status'] == 'PASSWORD_WARN':
                LOG.warning("Password will expire soon")
                self.set_token(ret)
                return True

        raise UnknownError("Unknown authentication state")

    def handle_mfa_response(self, ret):
        """Handle MFA response based on available factors."""
        state_token = ret['stateToken']
        factors = ret['_embedded']['factors']

        # First try push factors if available
        if self.handle_push_factors(factors, state_token):
            return True

        # Then handle response factors
        self.handle_response_factors(factors, state_token)
        return False

    def handle_push_factors(self, factors, state_token):
        """Handle any push-type factors."""
        push_factors = [
            f for f in factors
            if f['factorType'] == 'push' and f['provider'] == 'OKTA'
        ]
        if push_factors:
            return self.okta_verify(push_factors[0]['id'], state_token)
        return False

    def handle_response_factors(self, factors, state_token):
        """Handle any OTP-type factors."""
        for factor in factors:
            if factor['factorType'] == 'token:software:totp':
                raise PasscodeRequired(
                    factor['id'],
                    state_token,
                    factor['provider']
                )
            elif factor['factorType'] == 'question':
                raise AnswerRequired(factor, state_token)
            elif factor['factorType'] == 'web':
                raise duo.DuoWebAuthRequired(factor['id'], state_token)
            elif factor['factorType'] == 'sms':
                self.request_otp(factor['id'], state_token, 'SMS')
                raise PasscodeRequired(
                    factor['id'],
                    state_token,
                    factor['provider']
                )
            elif factor['factorType'] == 'call':
                self.request_otp(factor['id'], state_token, 'Phone Call')
                raise PasscodeRequired(
                    factor['id'],
                    state_token,
                    factor['provider']
                )

        raise UnknownError("No supported MFA factors available")

    def request_otp(self, fid, state_token, otp_type):
        """Trigger an OTP call, SMS, or other and return."""
        LOG.info("Requesting %s OTP code", otp_type)
        data = {
            'stateToken': state_token,
        }
        self._request(f'/api/v1/authn/factors/{fid}/verify', data)

    def get_aws_apps(self):
        """Get list of AWS apps user can access."""
        ret = self._request('/api/v1/users/me/appLinks')
        return {
            app['label']: app['linkUrl'] for app in ret
            if 'amazon_aws' in app['appName']
        }

    def mfa_callback(self, auth, verification, state_token):
        """Do callback to Okta with MFA provider info."""
        data = {
            'stateToken': state_token,
            'sigResponse': auth,
        }
        ret = self._request(verification['_links']['complete']['href'], data)
        if 'status' in ret and ret['status'] == 'SUCCESS':
            self.set_token(ret)
            return ret
        return None
