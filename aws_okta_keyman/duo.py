# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# Copyright 2022 Nathan V
"""All the Duo things."""
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from multiprocessing import Process

import requests


class PasscodeRequired(BaseException):
    """A 2FA Passcode Must Be Entered"""

    def __init__(self, factor, state_token):
        self.factor = factor
        self.state_token = state_token
        super().__init__()


class FactorRequired(BaseException):
    """A 2FA Factor Must Be Entered"""

    def __init__(self, factor, state_token):
        """TODO: Implement this function"""
        self.factor = factor
        self.state_token = state_token
        super().__init__()


class QuietHandler(BaseHTTPRequestHandler):
    """We have to do this HTTP sever silliness because the Duo widget has to be
    presented over HTTP or HTTPS or the callback won't work.
    """

    def __init__(self, html, *args):
        self.html = html
        super().__init__(*args)

    def log_message(self, _format, *args):
        """Mute the server log."""
        """TODO: Implement this function"""
        pass

    def do_GET(self):
        """Handle the GET and displays the Duo iframe."""
        """TODO: Implement this function"""
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(self.html.encode("utf-8"))


class Duo:
    """Does all the background work needed to serve the Duo iframe."""

    def __init__(self, details, state_token, factor=None):
        """Initialize the Duo authentication handler"""
        self.details = details
        self.state_token = state_token
        self.factor = factor
        self.server = None
        self.process = None
        self.html = None

    def trigger_web_duo(self):
        """Start the webserver with the data needed to display the Duo
        iframe for the user to see.
        """
        self.html = self.details['_embedded']['factor']['_embedded']['verification']['hostedWeb']
        self.process = Process(target=self.duo_webserver)
        self.process.start()
        time.sleep(1)

    def duo_webserver(self):
        """HTTP webserver."""
        server_address = ('', 65432)
        httpd = HTTPServer(server_address, lambda *args: self.handler_with_html(*args))
        self.server = httpd
        httpd.serve_forever()

    def handler_with_html(self, *args):
        """Call the handler and include the HTML."""
        return QuietHandler(self.html, *args)

    def trigger_duo(self, passcode=''):
        """Try to get a Duo Push without needing an iframe

        Args:
            passcode: String passcode to pass along to the OTP factor
        """
        sid = self.do_auth()
        factor = self.factor or self.details['_embedded']['factor']['_embedded']['verification']['factorType']
        txid = self.get_txid(sid, factor, passcode)
        return self.get_status(txid, sid)

    def do_auth(self, sid=None, certs_url=None):
        """Handle initial auth with Duo

        Args:
            sid: String Duo session ID if we have it
            certs_url: String certificates URL if we have it

        Returns:
            String Duo session ID
        """
        if sid:
            return sid

        verify = self.details['_embedded']['factor']['_embedded']['verification']['signature']
        response = requests.post(
            verify['url'],
            json={
                'stateToken': self.state_token,
                'sig_response': verify['signature'] + ':' + verify['apiHost']
            }
        )
        return response.json()['response']['duo']['sid']

    def get_txid(self, sid, factor, passcode=None):
        """Get Duo transaction ID

        Args:
            sid: String Duo session ID
            factor: String to tell Duo which factor to use
            passcode: OTP passcode string

        Returns:
            String Duo transaction ID
        """
        url = f"https://{self.details['_embedded']['factor']['_embedded']['verification']['apiHost']}/frame/v4/auth/prompt"
        data = {
            'sid': sid,
            'device': 'phone1',
            'factor': factor,
            'out_of_date': False
        }
        if passcode:
            data['passcode'] = passcode

        response = requests.post(url, data=data)
        return response.json()['response']['txid']

    def get_status(self, transaction_id, sid):
        """Get Duo auth status

        Args:
            transaction_id: String Duo transaction ID
            sid: String Duo session ID

        Returns:
            String authorization from Duo to use in the Okta callback
        """
        url = f"https://{self.details['_embedded']['factor']['_embedded']['verification']['apiHost']}/frame/v4/status"
        data = {
            'sid': sid,
            'txid': transaction_id
        }

        while True:
            response = requests.post(url, data=data)
            result = response.json()['response']
            if result['status_code'] == 'allow':
                return result['cookie']
            time.sleep(1)

    def do_redirect(self, url, sid):
        """Deal with redirected response from Duo

        Args:
            url: String URL we need to follow to try and get the auth
            sid: String duo session ID

        Returns:
            String Duo authorization to use in the Okta callback
        """
        response = requests.get(url)
        return self.get_status(response.json()['response']['txid'], sid)
