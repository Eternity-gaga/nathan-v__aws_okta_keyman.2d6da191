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
"""This contains all of the Okta SML specific code."""
import base64
import logging
import re

import requests
from bs4 import BeautifulSoup

from aws_okta_keyman import okta
from aws_okta_keyman.metadata import __version__

LOG = logging.getLogger(__name__)


class OktaSaml(okta.Okta):
    """Handle the SAML part of talking to Okta."""

    @staticmethod
    def assertion(html):
        """Parse the assertion from the SAML response.

        Args:
        html: Bytes string from AWS response

        Returns: String of the assertion
        """
        soup = BeautifulSoup(html, 'html.parser')
        input_tag = soup.find('input', {'name': 'SAMLResponse'})
        if input_tag:
            return input_tag.get('value')
        return None

    @staticmethod
    def get_okta_error_from_response(resp):
        """Parse the Okta error from the HTML response.

        Args:
        resp: Requests response object

        Returns: String error from the HTML
        """
        soup = BeautifulSoup(resp.text, 'html.parser')
        error_div = soup.find('div', {'class': 'error'})
        if error_div:
            return error_div.text.strip()
        return "Unknown error from Okta"

    @staticmethod
    def get_state_token_from_html(html):
        """Parse the Okta HTML response for a state token we need. Luckily the
        format is inconsistent..

        Args:
        html: Bytes string html contents from requests

        Returns: String state token
        """
        soup = BeautifulSoup(html, 'html.parser')
        
        # First try to find in hidden input
        token_input = soup.find('input', {'name': 'token'})
        if token_input:
            return token_input.get('value')
            
        # Then try to find in JavaScript variable
        script_tags = soup.find_all('script')
        for script in script_tags:
            if script.string:
                match = re.search(r'var\s+token\s*=\s*[\'"]([^\'"]+)[\'"]', script.string)
                if match:
                    return match.group(1)
                    
        return None

    def get_assertion(self, appid):
        """Call Okta and get the assertion.

        Args: String appid

        Returns: String SAML response
        """
        session = requests.Session()
        session.headers.update({
            'User-Agent': 'aws-okta-keyman/{}'.format(__version__),
            'Accept': 'application/xml, text/xml, */*',
        })

        # Get the SAML response from Okta
        resp = session.get(
            '{}/home/amazon_aws/{}/sso/saml'.format(
                self._okta_org_url,
                appid,
            ),
            allow_redirects=True,
        )

        if resp.status_code != 200:
            error = self.get_okta_error_from_response(resp)
            raise Exception('Failed to get SAML response: {}'.format(error))

        assertion = self.assertion(resp.content)
        if not assertion:
            raise Exception('No SAML assertion found in response')

        return assertion
