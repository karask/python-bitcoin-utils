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
from base64 import b64encode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from bitcoinutils.proxy import NodeProxy, RPCException


class FakeNode(BaseHTTPRequestHandler):
    """Return 7 for every call, or a 401 page if the credentials are wrong."""

    protocol_version = "HTTP/1.1"
    credentials = "Basic " + b64encode(b"user:password").decode()

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.headers["Authorization"] != self.credentials:
            self.reply(401, "text/html; charset=ISO-8859-1", b"")
        elif isinstance(request, list):
            results = [{"result": 7, "error": None, "id": c["id"]} for c in request]
            self.reply(200, "application/json", json.dumps(results).encode())
        else:
            result = {"result": 7, "error": None, "id": request["id"]}
            self.reply(200, "application/json", json.dumps(result).encode())

    def reply(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        # Close the connection without announcing it, as bitcoind does when idle.
        self.close_connection = True

    def log_message(self, *args):
        pass


class TestNodeProxyBatch(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeNode)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def proxy(self, password="password"):
        return NodeProxy("user", password, port=self.server.server_port)

    def test_batch_after_connection_was_closed(self):
        proxy = self.proxy()
        self.assertEqual(proxy.getblockcount(), 7)
        self.assertEqual(proxy.batch_([["getblockcount"], ["getblockhash", 0]]), [7, 7])

    def test_batch_wrong_password(self):
        with self.assertRaisesRegex(RPCException, "401 Unauthorized"):
            self.proxy("wrong").batch_([["getblockcount"]])

    def test_batch_node_unreachable(self):
        proxy = self.proxy()
        self.server.shutdown()
        self.server.server_close()
        with self.assertRaisesRegex(RPCException, "Batch request to 127.0.0.1"):
            proxy.batch_([["getblockcount"]])


if __name__ == "__main__":
    unittest.main()
