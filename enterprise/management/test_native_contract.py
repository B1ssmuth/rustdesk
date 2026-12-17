"""Regression cases for policy batching and the Management database boundary."""
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import psycopg
from fastapi import HTTPException

import app
import managed_ad
import native_windows


class Boundaries(unittest.TestCase):
    def test_batch_keeps_only_unprotected_candidates(self):
        db = Mock()
        codes = [uuid4() for _ in range(256)]
        device = uuid4()
        db.execute.return_value.fetchall.return_value = [{"msi_product_code": codes[0]}]
        rows = [dict(kind="msi", product_code=str(code), target=f"{index:064x}",
                     name="Program", version="1", publisher="Vendor") for index, code in enumerate(codes)]
        with patch.object(native_windows, "approved_exe_removals", return_value={}):
            result = native_windows.validate_candidates(db, device, {"rows": rows}, "operator")
        db.execute.assert_called_once()
        self.assertEqual(db.execute.call_args.args[1][0], device)
        self.assertCountEqual(db.execute.call_args.args[1][1], list(map(str, codes)))
        self.assertEqual([r["product_code"] for r in result["rows"]], list(map(str, codes[1:])))
        self.assertEqual(result["blocked"][0]["reason"], "windows_policy")
        self.assertEqual(result["blocked"][0]["product_code"], str(codes[0]))

    def test_no_query_for_absent_product_code(self):
        db = Mock()
        self.assertFalse(native_windows.known_gpsi(db, uuid4(), {}))
        db.execute.assert_not_called()

    def test_lost_connection_does_not_expose_dsn(self):
        with patch.object(app, "database_url", return_value="fixture"), patch.object(psycopg, "connect") as connect:
            session = app.get_db()
            next(session)
            with self.assertRaises(HTTPException) as error:
                session.throw(psycopg.OperationalError("sensitive connection details"))
            connect.return_value.__exit__.assert_called_once()
            self.assertEqual(error.exception.status_code, 503)
            self.assertNotIn("sensitive", error.exception.detail)

    def test_permissions_require_both_ad_and_mfa(self):
        for mask in range(8):
            roles = [role for i, role in enumerate(managed_ad.OPERATOR_GROUPS) if mask & (1 << i)]
            for ad in (False, True):
                for mfa in (False, True):
                    user = dict(permissions=roles, managed_ad=ad, ad_mfa=mfa)
                    self.assertEqual(list(managed_ad.session_permissions(user)), roles if ad and mfa else [])
