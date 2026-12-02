import os
import unittest
from unittest.mock import Mock, patch

from ldap3.core.exceptions import LDAPSocketOpenError

from ad_login import verify_ad


class AdLoginTests(unittest.TestCase):
    def test_password_bind_uses_same_ldap_server_and_exact_sid(self):
        sid = "S-1-5-21-12-13-14-101"
        binary_sid = bytes.fromhex("0105000000000005150000000c0000000d0000000e00000065000000")
        client = Mock()
        dn = "CN=Operator,OU=IT,DC=example,DC=test"
        client.response = [{
            "type": "searchResEntry", "dn": dn,
            "raw_attributes": {"objectSid": [binary_sid]},
        }]
        client.search.return_value = True
        with (patch.dict(os.environ, {"YESDESK_AD_LOGIN": "1"}),
              patch("ad_login.read_directory", side_effect=lambda read: read(client, "DC=example,DC=test", ())),
              patch("ad_login.Connection") as connection):
            account = connection.return_value
            account.bind.return_value = True
            account.closed = False
            self.assertTrue(verify_ad(sid, "fixture password"))
            connection.assert_called_once_with(client.server, user=dn, password="fixture password",
                                               auto_referrals=False, read_only=True, receive_timeout=5)
            account.bind.assert_called_once_with()
            account.unbind.assert_called_once_with()
            ldap_filter = client.search.call_args.args[1]
            self.assertIn("".join(f"\\{byte:02x}" for byte in binary_sid), ldap_filter)
            self.assertIn("(!(userAccountControl:1.2.840.113556.1.4.803:=2))", ldap_filter)
            connection.reset_mock()
            self.assertFalse(verify_ad("S-1-5-21-12-13-14-102", "fixture password"))
            connection.assert_not_called()

    def test_directory_error_fails_closed(self):
        with (patch.dict(os.environ, {"YESDESK_AD_LOGIN": "1"}),
              patch("ad_login.read_directory", side_effect=LDAPSocketOpenError)):
            self.assertFalse(verify_ad("S-1-5-21-12-13-14-101", "fixture password"))
