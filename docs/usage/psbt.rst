PSBT
====

The :mod:`bitcoinutils.psbt` module implements Partially Signed Bitcoin
Transactions, in both of their versions:

* Version 0 (BIP-174) contains the complete unsigned transaction.
* Version 2 (BIP-370) contains the parts of the transaction, so inputs and
  outputs can be added after the PSBT is created.

There is no version 1. The library creates version 0 PSBTs unless you ask for
version 2, and it reads both.

Roles
-----

The ``PSBT`` class can act as:

* Creator: wrap an unsigned ``Transaction``, or start with an empty version 2
  PSBT with ``create_v2``.
* Constructor (only version 2): add inputs and outputs with ``add_input`` and
  ``add_output``.
* Updater: attach UTXO and script metadata with ``update_input``.
* Signer: call ``sign_input`` with a ``PrivateKey``.
* Combiner: merge compatible PSBTs with ``combine``.
* Finalizer: call ``finalize`` or ``finalize_input``.
* Extractor: call ``extract_transaction``.

Minimal Flow
------------

.. code-block:: python

   psbt = PSBT(tx)
   psbt.update_input(0, non_witness_utxo=previous_tx, redeem_script=redeem_script)
   psbt.sign_input(0, private_key)
   psbt.finalize()
   final_tx = psbt.extract_transaction()

This is the same in both versions. Use ``PSBT(tx, version=2)`` for version 2.

Legacy inputs, i.e. those without segwit, need ``non_witness_utxo``, the whole
transaction that they spend from. Their signatures do not commit to the amount
of the input, so it has to come from a transaction that can be checked.

Version 2
---------

The global map of a version 0 PSBT has the unsigned transaction. A version 2
PSBT has no transaction. Its parts are in the maps that they belong to:

==================================  ===========================================
Attribute                           Field
==================================  ===========================================
``psbt.tx_version``                 ``PSBT_GLOBAL_TX_VERSION``
``psbt.fallback_locktime``          ``PSBT_GLOBAL_FALLBACK_LOCKTIME``
``psbt.tx_modifiable``              ``PSBT_GLOBAL_TX_MODIFIABLE``
``input.previous_txid``             ``PSBT_IN_PREVIOUS_TXID``
``input.output_index``              ``PSBT_IN_OUTPUT_INDEX``
``input.sequence``                  ``PSBT_IN_SEQUENCE``
``input.required_time_locktime``    ``PSBT_IN_REQUIRED_TIME_LOCKTIME``
``input.required_height_locktime``  ``PSBT_IN_REQUIRED_HEIGHT_LOCKTIME``
``output.amount``                   ``PSBT_OUT_AMOUNT``
``output.script``                   ``PSBT_OUT_SCRIPT``
==================================  ===========================================

``psbt.tx`` still gives the unsigned transaction, but in version 2 it is built
from these fields every time. Change the fields and not the transaction.

Several parties can create a transaction together:

.. code-block:: python

   # Alice creates the PSBT and adds her input
   psbt = PSBT.create_v2()
   index = psbt.add_input(alice_txin)
   psbt.update_input(index, witness_utxo=alice_utxo)
   psbt_b64 = psbt.to_base64()

   # Bob adds an input and an output
   psbt = PSBT.from_base64(psbt_b64)
   index = psbt.add_input(bob_txin)
   psbt.update_input(index, witness_utxo=bob_utxo)
   psbt.add_output(txout)

   # Nothing else can be added from now on
   psbt.tx_modifiable = 0

What can be added
^^^^^^^^^^^^^^^^^

``tx_modifiable`` has the flags ``PSBT_INPUTS_MODIFIABLE`` and
``PSBT_OUTPUTS_MODIFIABLE``. ``add_input`` and ``add_output`` raise a
``ValueError`` if their flag is not set. ``sign_input`` clears the flags for what
the new signature commits to:

==================================  ================  =================
Sighash type of the signature       Inputs can be     Outputs can be
                                    added             added
==================================  ================  =================
``SIGHASH_ALL``                     no                no
``SIGHASH_NONE``                    no                yes
``SIGHASH_SINGLE``                  no                no
``ALL`` with ``ANYONECANPAY``       yes               no
``NONE`` with ``ANYONECANPAY``      yes               yes
``SINGLE`` with ``ANYONECANPAY``    yes               no
==================================  ================  =================

Locktime
^^^^^^^^

A transaction has one locktime, but each input can require its own, e.g. because
its script has ``OP_CHECKLOCKTIMEVERIFY``. An input can require a block height, a
time, or accept either one:

.. code-block:: python

   psbt = PSBT.create_v2(fallback_locktime=0)
   psbt.add_input(txin1, required_height_locktime=800000)
   psbt.add_input(txin2, required_height_locktime=850000)
   psbt.get_locktime()  # 850000, which is enough for both

If no input requires a locktime then it is ``fallback_locktime``. An input that
only accepts a time can't be added next to one that only accepts a height. After
the first signature, an input that would change the locktime can't be added
either, since all signatures commit to it.

Converting
^^^^^^^^^^

``to_version`` converts between the versions, e.g. for software that only knows
version 0. The transaction stays the same, so the signatures are still valid:

.. code-block:: python

   psbt_v0 = psbt.to_version(0)

Version 0 has no place for ``tx_modifiable`` and for the locktimes that the
inputs require, so they are lost and the transaction is fixed as it is.

Two Participants Walkthrough
----------------------------

This example needs no node. Alice and Bob build and sign a transaction together
with a version 2 PSBT.

.. literalinclude:: ../../examples/psbt/psbt_v2_two_participants.py
   :language: python
   :start-at: from bitcoinutils.keys

2-of-3 Multisig Walkthrough
---------------------------

The examples include a complete 2-of-3 P2SH multisig PSBT workflow split across
creator and signer scripts.

.. literalinclude:: ../../examples/psbt/PSBT_2of3_MULTISIG.md
   :language: markdown
   :linenos:
