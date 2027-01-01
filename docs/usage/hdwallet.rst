HD Wallets
==========

``bitcoinutils.hdwallet.HDWallet`` implements the small BIP-32/BIP-39 subset
used by the examples: derive private keys from a mnemonic, a seed or an extended
private key and return them as ``PrivateKey`` objects or as extended keys. It can
also create new mnemonics.

From a Mnemonic
---------------

.. code-block:: python

   from bitcoinutils.hdwallet import HDWallet

   mnemonic = "addict weather world sense idle purity rich wagon ankle fall cheese spatial"
   wallet = HDWallet.from_mnemonic(mnemonic)
   wallet.from_path("m/84'/1'/0'/0/0")

   private_key = wallet.get_private_key()
   print(private_key.get_public_key().get_segwit_address().to_string())

The words must be from the English BIP-39 list and the checksum must be right,
otherwise a ``ValueError`` is raised. This way a typo doesn't silently give another
wallet. Use ``HDWallet.from_mnemonic(mnemonic, check_mnemonic=False)`` for a
mnemonic in another language.

A mnemonic can also have a passphrase, sometimes called the 25th word. It is not
checked: every passphrase gives a valid but different wallet, so a typo in it opens
an empty wallet and not an error.

.. code-block:: python

   wallet = HDWallet.from_mnemonic(mnemonic, passphrase="TREZOR")

The seed is created from the mnemonic and the passphrase with PBKDF2-HMAC-SHA512.
Python's ``hashlib.pbkdf2_hmac`` is used when it exists. Where it doesn't, like in
Pyodide (Python in the browser), a pure Python version gives the same seed.

Creating a Mnemonic
-------------------

A mnemonic is a readable form of some random bytes, called the entropy. BIP-39
adds a short checksum to the entropy and splits the result into groups of 11 bits.
Each group is the position of a word in the word list.

.. code-block:: python

   from bitcoinutils.hdwallet import entropy_to_mnemonic, generate_mnemonic

   # 12 new random words, or pass 15, 18, 21 or 24
   mnemonic = generate_mnemonic()

   # the same entropy always gives the same words
   print(entropy_to_mnemonic("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f"))
   # legal winner thank year wave sausage worth useful legal winner thank yellow

Anyone who knows the entropy knows the wallet, so ``generate_mnemonic`` takes it
from the operating system's secure random source. Use ``entropy_to_mnemonic`` with
your own entropy only if it is really random.

From a Seed
-----------

BIP-32 creates the master key from a seed of 16 to 64 bytes. A mnemonic is first
turned into such a seed, and ``from_seed`` starts from the seed itself, given as
hex or bytes. The test vectors of BIP-32 are given as seeds.

.. code-block:: python

   wallet = HDWallet.from_seed("000102030405060708090a0b0c0d0e0f", "m/0'/1")

From an Extended Private Key
----------------------------

.. code-block:: python

   wallet = HDWallet.from_xprivate_key(tprv, "m/86'/1'/0'/0/0")
   print(wallet.get_private_key().get_public_key().get_taproot_address().to_string())

Exporting Extended Keys
-----------------------

An extended key is a key together with its chain code, which is what is needed to
derive its children. It also has its depth, the fingerprint of its parent and its
child number, which show where it is in the tree.

.. code-block:: python

   wallet.from_path("m/84'/1'/0'")

   print(wallet.get_xprivate_key())  # tprv...
   print(wallet.get_xpublic_key())   # tpub...

The extended public key of an account can be given to a watch-only wallet, which
can then derive the account's addresses but can't spend. Keep it private too: it
shows all these addresses, and together with the private key of one non-hardened
child it gives the private key of the account.

A wallet that was created from an extended private key keeps its network (``xprv``
or ``tprv``). Otherwise the network that was selected with ``setup`` when the wallet
was created is used.

Paths
-----

Only absolute paths starting with ``m/`` are supported. Hardened components may
use ``'``, ``h``, or ``H``.

Common testnet examples:

* ``m/44'/1'/0'/0/0`` for legacy P2PKH intent.
* ``m/84'/1'/0'/0/0`` for native SegWit P2WPKH intent.
* ``m/86'/1'/0'/0/0`` for Taproot P2TR intent.

Example
-------

.. literalinclude:: ../../examples/hd_keys_detailed.py
   :language: python
   :linenos:
