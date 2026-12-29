# Copyright 2026 Zuhal Karadavut
# SPDX-License-Identifier: Apache-2.0

"""Rule 14 for subtraction: SUM(a - b) vs SUM(a) - SUM(b), plus its SQLite oracle."""

from __future__ import annotations

import sqlite3
import unittest

from schema_gate import scan_sql_text

from tests._helpers import multi_rule_schema_conn


def run_db(ddl: list[str], query: str) -> list[tuple[object, ...]]:
    conn = sqlite3.connect(":memory:")
    try:
        for stmt in ddl:
            conn.execute(stmt)
        return conn.execute(query).fetchall()
    finally:
        conn.close()


class TestRule14SumSubtraction(unittest.TestCase):
    def test_rule14_sum_of_subtraction(self) -> None:
        conn = multi_rule_schema_conn()
        try:
            sound = scan_sql_text(conn, "SELECT SUM(m.x - m.id) FROM m", rules="rule14")
            self.assertEqual(len(sound), 1)
            self.assertTrue(sound[0].allowed)
            self.assertEqual(sound[0].rule, "rule14")
            self.assertEqual(sound[0].display_expression(), "SUM(m.x - m.id)")
            self.assertIn("it equals SUM(m.x) - SUM(m.id)", sound[0].reason)

            mixed = scan_sql_text(
                conn, "SELECT SUM(m.x - m.id + m.id), SUM(m.x + -m.note) FROM m", rules="rule14"
            )
            self.assertEqual(len(mixed), 2)
            self.assertEqual([item.allowed for item in mixed], [True, False])

            # The '-' in 1e-3 is an exponent sign, not a binary subtraction.
            exponent = scan_sql_text(conn, "SELECT SUM(1e-3 + m.x) FROM m", rules="rule14")
            self.assertEqual(len(exponent), 1)
            self.assertIn("it is not guaranteed to equal SUM(1 e - 3) + SUM(m.x)", exponent[0].reason)

            nullable = scan_sql_text(conn, "SELECT SUM(m.x - m.note) FROM m", rules="rule14")
            self.assertEqual(len(nullable), 1)
            self.assertFalse(nullable[0].allowed)
            self.assertIn("m.note is nullable", nullable[0].reason)
            self.assertIn("SUM(m.x) - SUM(m.note)", nullable[0].reason)

            outer_ext = scan_sql_text(
                conn, "SELECT SUM(s.id - m.x) FROM s LEFT JOIN m ON s.id = m.id", rules="rule14"
            )
            self.assertEqual(len(outer_ext), 1)
            self.assertFalse(outer_ext[0].allowed)
            self.assertIn("outer join", outer_ext[0].reason)

            nested = scan_sql_text(conn, "SELECT SUM(m.x - (m.id - m.x)) FROM m", rules="rule14")
            self.assertEqual(len(nested), 1)
            self.assertTrue(nested[0].allowed)
            self.assertIn("it equals SUM(m.x) - SUM(m.id) + SUM(m.x)", nested[0].reason)

            # Unary minus is not a binary split, so these stay out of rule 14.
            unary = scan_sql_text(conn, "SELECT SUM(-m.note), SUM(-(m.x + m.note)) FROM m", rules="rule14")
            self.assertEqual(unary, [])

            # Plain addition and the other ignored shapes are unchanged.
            ignored = scan_sql_text(
                conn, "SELECT SUM(m.note), SUM(+m.note), SUM(DISTINCT m.x - m.note), SUM(1 - 2) FROM m", rules="rule14"
            )
            self.assertEqual(ignored, [])
        finally:
            conn.close()

    def test_sum_of_subtraction_vs_sum_minus_sum_with_nulls(self) -> None:
        q_sum_sub = "SELECT SUM(a - b) FROM t"
        q_sub_sums = "SELECT SUM(a) - SUM(b) FROM t"

        # Nullable column: a - b is NULL when either operand is NULL, so SUM(a - b) skips the row.
        ddl_null = [
            "CREATE TABLE t (a INT, b INT);",
            "INSERT INTO t VALUES (10, 1), (5, NULL);",
        ]
        self.assertEqual(run_db(ddl_null, q_sum_sub), [(9,)])
        self.assertEqual(run_db(ddl_null, q_sub_sums), [(14,)])

        # Both columns NOT NULL: exact equivalence restored.
        ddl_nn = [
            "CREATE TABLE t (a INT NOT NULL, b INT NOT NULL);",
            "INSERT INTO t VALUES (10, 1), (5, 20), (3, 30);",
        ]
        self.assertEqual(run_db(ddl_nn, q_sum_sub), [(-33,)])
        self.assertEqual(run_db(ddl_nn, q_sub_sums), [(-33,)])

        # Empty table: both return NULL.
        ddl_empty = ["CREATE TABLE t (a INT NOT NULL, b INT NOT NULL);"]
        self.assertEqual(run_db(ddl_empty, q_sum_sub), [(None,)])
        self.assertEqual(run_db(ddl_empty, q_sub_sums), [(None,)])


if __name__ == "__main__":
    unittest.main()
