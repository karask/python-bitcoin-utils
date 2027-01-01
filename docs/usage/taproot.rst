Taproot
=======

Taproot support includes P2TR addresses, key-path signing, script-path signing,
Taproot tweaks, and control blocks.

Addresses and Tweaks
--------------------

``PublicKey.get_taproot_address()`` returns a ``P2trAddress``. If scripts are
passed, the internal key is tweaked with the script tree commitment.

.. literalinclude:: ../../examples/keys_taproot_addresses.py
   :language: python
   :linenos:

Key-Path Spending
-----------------

For a key-path spend, call ``PrivateKey.sign_taproot_input`` with all input
scriptPubKeys and amounts.

.. literalinclude:: ../../examples/spend_p2tr_default_path.py
   :language: python
   :linenos:

Script-Path Spending
--------------------

Script-path spends add the executed tapleaf script and a control block to the
witness stack.

.. literalinclude:: ../../examples/spend_p2tr_single_script_by_script_path.py
   :language: python
   :linenos:

OP_CODESEPARATOR
~~~~~~~~~~~~~~~~

A tapscript signature commits to the position of the last ``OP_CODESEPARATOR`` that
was executed before its ``OP_CHECKSIG`` (BIP-342). Pass it as ``codesep_pos``. The
position counts opcodes from 0, and a data push counts as one opcode:

.. code-block:: python

   # position:       0        1                    2                   3        4
   leaf = Script([pub_a, "OP_CHECKSIGVERIFY", "OP_CODESEPARATOR", pub_b, "OP_CHECKSIG"])

   # no OP_CODESEPARATOR was executed before the first signature check
   sig_a = priv_a.sign_taproot_input(
       tx, 0, script_pubkeys, amounts, script_path=True, tapleaf_script=leaf
   )
   sig_b = priv_b.sign_taproot_input(
       tx, 0, script_pubkeys, amounts, script_path=True, tapleaf_script=leaf,
       codesep_pos=2,
   )

``codesep_pos`` has no effect on key path spends, which have no script. Signing
with a PSBT always assumes that no ``OP_CODESEPARATOR`` was executed.

With PSBT
---------

A PSBT can carry the internal key, the scripts and the control blocks, so that
each signer only needs a private key. See the Taproot section in :doc:`psbt`.

Multiple Script Paths
---------------------

The examples directory contains two-, three-, and four-leaf Taproot trees.

.. literalinclude:: ../../examples/send_to_p2tr_with_three_scripts.py
   :language: python
   :linenos:
