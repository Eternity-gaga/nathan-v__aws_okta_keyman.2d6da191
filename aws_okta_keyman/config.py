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
# Copyright 2018 Nextdoor.com, Inc
# Copyright 2022 Nathan V
"""
Config module is a config object that handles passed-in args and an optional
local config file.
"""
import argparse
import getpass
import logging
import os
import sys
import textwrap

import yaml

from aws_okta_keyman.metadata import __version__

LOG = logging.getLogger(__name__)


class Config:
    """Config class for all tool configuration settings."""

    def __init__(self, argv):
        """Initialize the Config object with command line arguments."""
        self.argv = argv
        self.args = None
        self.config = {}
        self.okta_org = None
        self.okta_aws_app_url = None
        self.username = None
        self.password = None
        self.appid = None
        self.role = None
        self.duration = None
        self.duo_factor = None
        self.duo_device = None
        self.write_config = False
        self.quiet = False
        self.debug = False
        self.config_path = None

    def full_app_url(self):
        """Retrieve the full Okta app URL."""
        if not self.okta_org or not self.okta_aws_app_url:
            return None
        return f"https://{self.okta_org}/{self.okta_aws_app_url}"

    def set_appid_from_account_id(self, account_id):
        """Take an account ID (list index) and sets the appid based on that."""
        if isinstance(account_id, int) and self.accounts:
            self.appid = self.accounts[account_id].get('appid')

    def validate(self):
        """Ensure we have all the settings we need before continuing."""
        required = ['okta_org', 'username']
        for field in required:
            if not getattr(self, field):
                raise ValueError(f"Missing required configuration: {field}")

    def get_config(self):
        """Get the config and set everything up based on the args and/or local
        config file.
        """
        self.args = self.parse_args()
        if self.args.config:
            self.parse_config(self.args.config)
        self._apply_args_to_config()
        self.validate()

    def _apply_args_to_config(self):
        """Apply command line arguments to the configuration."""
        if self.args:
            for key, value in vars(self.args).items():
                if value is not None:
                    setattr(self, key, value)

    @staticmethod
    def usage_epilog():
        """Epilog string for argparse."""
        return textwrap.dedent("""
            Examples:
              Basic usage:
                aws-okta-keyman -o example.okta.com -u user@example.com

              Using a config file:
                aws-okta-keyman -c ~/.aws-okta-keyman.yml
            """)

    def parse_args(self, main_required=True):
        """Return a configured ArgumentParser for the CLI options."""
        parser = argparse.ArgumentParser(
            description='AWS Okta Keyman',
            epilog=self.usage_epilog(),
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )

        # Main arguments
        main_group = parser.add_argument_group('main arguments')
        self.main_args(main_group, required=main_required)

        # Optional arguments
        optional_group = parser.add_argument_group('optional arguments')
        self.optional_args(optional_group)

        return parser.parse_args(self.argv)

    @staticmethod
    def main_args(arg_group, required=False):
        """Handle primary arguments for the script; things we must have to run.
        Can be marked as optional if we have a config file.
        """
        arg_group.add_argument(
            '-o', '--okta-org',
            help='Okta organization domain (example.okta.com)',
            required=required,
        )
        arg_group.add_argument(
            '-u', '--username',
            help='Okta username',
            required=required,
        )
        arg_group.add_argument(
            '-a', '--appid',
            help='Okta AWS App ID',
            required=required,
        )
        arg_group.add_argument(
            '-c', '--config',
            help='Path to config file',
        )

    @staticmethod
    def optional_args(optional_args):
        """Define the always-optional arguments."""
        optional_args.add_argument(
            '-r', '--role',
            help='AWS Role to assume',
        )
        optional_args.add_argument(
            '-D', '--duration',
            type=int,
            help='Duration in seconds for AWS session',
        )
        optional_args.add_argument(
            '-d', '--debug',
            action='store_true',
            help='Enable debug logging',
        )
        optional_args.add_argument(
            '-q', '--quiet',
            action='store_true',
            help='Quiet output',
        )
        optional_args.add_argument(
            '-w', '--write-config',
            action='store_true',
            help='Write current settings to config file',
        )

    @staticmethod
    def read_yaml(filename, raise_on_error=False):
        """Read a YAML file and optionally raise if anything goes wrong."""
        try:
            with open(filename, 'r') as f:
                return yaml.safe_load(f)
        except (IOError, yaml.YAMLError) as e:
            if raise_on_error:
                raise
            LOG.debug("Failed to read YAML file %s: %s", filename, e)
            return None

    def parse_config(self, filename):
        """Parse a configuration file and set the variables from it."""
        config = self.read_yaml(filename)
        if not config:
            return

        for key, value in config.items():
            if hasattr(self, key):
                setattr(self, key, value)

    def write_config(self):
        """Use provided arguments and existing config to write an updated
        config file.
        """
        if not self.config_path:
            return

        config = self.clean_config_for_write(vars(self))
        try:
            with open(self.config_path, 'w') as f:
                yaml.safe_dump(config, f, default_flow_style=False)
        except IOError as e:
            LOG.error("Failed to write config file: %s", e)

    @staticmethod
    def clean_config_for_write(config):
        """Remove args we don't want to save to a config file."""
        blacklist = ['password', 'debug', 'quiet', 'write_config']
        return {k: v for k, v in config.items() if v is not None and k not in blacklist}

    @staticmethod
    def user_input(text):
        """Wrap input() making testing support of py2 and py3 easier."""
        try:
            return input(text)
        except NameError:
            return raw_input(text)  # noqa: F821

    def interactive_config(self):
        """Runs an interactive configuration to make it simpler to create
        the config file. Always uses default path.
        """
        print("Interactive configuration for aws-okta-keyman")
        print("Please provide the following information:")

        self.okta_org = self.user_input("Okta organization domain (example.okta.com): ")
        self.username = self.user_input("Okta username: ")
        self.okta_aws_app_url = self.user_input("Okta AWS App URL (leave blank for default): ") or "home/amazon_aws/0123456789abcdef0123/123"
        self.role = self.user_input("Default AWS Role to assume (leave blank if unsure): ")
        self.duration = self.user_input("Default session duration in seconds (leave blank for default): ")

        self.config_path = os.path.expanduser("~/.aws-okta-keyman.yml")
        self.write_config()
        print(f"Configuration written to {self.config_path}")
