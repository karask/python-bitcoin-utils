# Copyright (C) 2018-2025 The python-bitcoin-utils developers
#
# This file is part of python-bitcoin-utils
#
# It is subject to the license terms in the LICENSE file found in the top-level
# directory of this distribution.
#
# No part of python-bitcoin-utils, including this file, may be copied, modified,
# propagated, or distributed except according to the terms contained in the
# LICENSE file.

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from bitcoinutils.proxy import NodeProxy, RPCException


class FakeNode(BaseHTTPRequestHandler):
    """Record every request and return "txid", unless the server is silent."""

    protocol_version = "HTTP/1.1"

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.methods.append(request["method"])
        # Close the connection after the response without announcing it, as
        # Bitcoin Core does with idle connections
        self.close_connection = True

        if self.server.mode == "hang":
            self.server.stop_hanging.wait(10)
        elif self.server.mode == "answer":
            result = {"result": "txid", "error": None, "id": request["id"]}
            body = json.dumps(result).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def log_message(self, *args):
        pass


class TestNodeProxyRetries(unittest.TestCase):
    """A call can be retried only while the node can't have received it."""

    def setUp(self):
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), FakeNode, bind_and_activate=False
        )
        self.server.server_bind()
        self.server.methods = []
        self.server.mode = "answer"
        self.server.stop_hanging = threading.Event()
        self.addCleanup(self.server.server_close)
        self.proxy = NodeProxy(
            "user", "password", port=self.server.server_address[1], timeout=0.5
        )

    def start_server(self, *args):
        self.server.server_activate()
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.stop_hanging.set)

    def test_timeout_is_not_retried(self):
        self.start_server()
        self.server.mode = "hang"
        with self.assertRaisesRegex(RPCException, "The node may have run it"):
            self.proxy.sendtoaddress("address", 1)
        self.assertEqual(self.server.methods, ["sendtoaddress"])

    def test_connection_closed_without_response_is_not_retried(self):
        self.start_server()
        self.server.mode = "close"
        with self.assertRaisesRegex(RPCException, "The node may have run it"):
            self.proxy.sendtoaddress("address", 1)
        self.assertEqual(self.server.methods, ["sendtoaddress"])

    def test_call_after_node_closed_the_connection(self):
        self.start_server()
        self.assertEqual(self.proxy.sendtoaddress("address", 1), "txid")
        self.assertEqual(self.proxy.sendtoaddress("address", 2), "txid")
        self.assertEqual(self.server.methods, ["sendtoaddress"] * 2)

    def test_refused_connection_is_retried(self):
        # the node starts while the proxy waits for the first retry
        with mock.patch("bitcoinutils.proxy.time.sleep", self.start_server):
            self.assertEqual(self.proxy.sendtoaddress("address", 1), "txid")
        self.assertEqual(self.server.methods, ["sendtoaddress"])

    def test_node_unreachable(self):
        with mock.patch("bitcoinutils.proxy.time.sleep") as sleep:
            with self.assertRaisesRegex(RPCException, "after 4 attempts"):
                self.proxy.getblockcount()
        self.assertEqual([call.args[0] for call in sleep.mock_calls], [0.5, 1, 2])


if __name__ == "__main__":
    unittest.main()
