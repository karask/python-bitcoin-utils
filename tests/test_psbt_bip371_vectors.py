# Copyright (C) 2018-2025 The python-bitcoin-utils developers
#
# This file is part of python-bitcoin-utils
#
# It is subject to the license terms in the LICENSE file found in the top-level
# directory of this distribution.
#
# No part of python-bitcoin-utils, including this file, may be copied,
# modified, propagated, or distributed except according to the terms contained
# in the LICENSE file.

"""BIP-371 (taproot fields for PSBT) official test vectors.

Test vectors are sourced from:
https://github.com/bitcoin/bips/blob/master/bip-0371.mediawiki#test-vectors
"""

import base64
import unittest

from bitcoinutils.keys import PublicKey
from bitcoinutils.psbt import PSBT, _get_control_block_output
from bitcoinutils.schnorr import schnorr_verify
from bitcoinutils.setup import setup
from bitcoinutils.utils import b_to_h, h_to_b, tapleaf_tagged_hash


# ---------------------------------------------------------------------------
# Invalid PSBTs, each with the error that it must fail with
# ---------------------------------------------------------------------------

INVALID_PSBTS = [
    # PSBT With PSBT_IN_TAP_INTERNAL_KEY key that is too long (incorrectly
    # serialized as compressed DER)
    (
        "Invalid length 33 of a taproot internal key",
        "cHNidP8BAHECAAAAASd0Srq/MCf+DWzyOpbu4u+xiO9SMBlUWFiD5ptmJLJCAAAAAAD/////Anh8AQAAAAAAFgAUg6fjS9mf8DpJYu+KGhAbspVGHs5gawQqAQAAABYAFHrDad8bIOAz1hFmI5V7CsSfPFLoAAAAAAABASsA8gUqAQAAACJRIFosLPW1LPMfg60ujaY/8DGD7Nj2CcdRCuikjgORCgdXARchAv40kGTJjW4qhT+jybEr2LMEoZwZXGDvp+4jkwRtP6IyAAAA",
    ),
    # PSBT With PSBT_IN_TAP_KEY_SIG signature that is too short
    (
        "Invalid length 63 of a taproot key path signature",
        "cHNidP8BAHECAAAAASd0Srq/MCf+DWzyOpbu4u+xiO9SMBlUWFiD5ptmJLJCAAAAAAD/////Anh8AQAAAAAAFgAUg6fjS9mf8DpJYu+KGhAbspVGHs5gawQqAQAAABYAFHrDad8bIOAz1hFmI5V7CsSfPFLoAAAAAAABASsA8gUqAQAAACJRIFosLPW1LPMfg60ujaY/8DGD7Nj2CcdRCuikjgORCgdXARM/Fzuz02wHSvtxb+xjB6BpouRQuZXzyCeFlFq43w4kJg3NcDsMvzTeOZGEqUgawrNYbbZgHwJqd/fkk4SBvDR1AAAA",
    ),
    # PSBT With PSBT_IN_TAP_KEY_SIG signature that is too long
    (
        "Invalid length 66 of a taproot key path signature",
        "cHNidP8BAHECAAAAASd0Srq/MCf+DWzyOpbu4u+xiO9SMBlUWFiD5ptmJLJCAAAAAAD/////Anh8AQAAAAAAFgAUg6fjS9mf8DpJYu+KGhAbspVGHs5gawQqAQAAABYAFHrDad8bIOAz1hFmI5V7CsSfPFLoAAAAAAABASsA8gUqAQAAACJRIFosLPW1LPMfg60ujaY/8DGD7Nj2CcdRCuikjgORCgdXARNCFzuz02wHSvtxb+xjB6BpouRQuZXzyCeFlFq43w4kJg3NcDsMvzTeOZGEqUgawrNYbbZgHwJqd/fkk4SBvDR1FwGqAAAA",
    ),
    # PSBT With PSBT_IN_TAP_BIP32_DERIVATION key that is too long (incorrectly
    # serialized as compressed DER)
    (
        "Invalid length 33 of an x-only public key",
        "cHNidP8BAHECAAAAASd0Srq/MCf+DWzyOpbu4u+xiO9SMBlUWFiD5ptmJLJCAAAAAAD/////Anh8AQAAAAAAFgAUg6fjS9mf8DpJYu+KGhAbspVGHs5gawQqAQAAABYAFHrDad8bIOAz1hFmI5V7CsSfPFLoAAAAAAABASsA8gUqAQAAACJRIFosLPW1LPMfg60ujaY/8DGD7Nj2CcdRCuikjgORCgdXIhYC/jSQZMmNbiqFP6PJsSvYswShnBlcYO+n7iOTBG0/ojIZAHcrLadWAACAAQAAgAAAAIABAAAAAAAAAAAAAA==",
    ),
    # PSBT With PSBT_OUT_TAP_INTERNAL_KEY key that is too long (incorrectly
    # serialized as compressed DER)
    (
        "Invalid length 33 of a taproot internal key",
        "cHNidP8BAH0CAAAAASd0Srq/MCf+DWzyOpbu4u+xiO9SMBlUWFiD5ptmJLJCAAAAAAD/////Aoh7AQAAAAAAFgAUI4KHHH6EIaAAk/dU2RKB5nWHS59gawQqAQAAACJRIFosLPW1LPMfg60ujaY/8DGD7Nj2CcdRCuikjgORCgdXAAAAAAABASsA8gUqAQAAACJRIFosLPW1LPMfg60ujaY/8DGD7Nj2CcdRCuikjgORCgdXAAABBSEC/jSQZMmNbiqFP6PJsSvYswShnBlcYO+n7iOTBG0/ojIA",
    ),
    # PSBT With PSBT_OUT_TAP_BIP32_DERIVATION key that is too long (incorrectly
    # serialized as compressed DER)
    (
        "Invalid length 33 of an x-only public key",
        "cHNidP8BAH0CAAAAASd0Srq/MCf+DWzyOpbu4u+xiO9SMBlUWFiD5ptmJLJCAAAAAAD/////Aoh7AQAAAAAAFgAUI4KHHH6EIaAAk/dU2RKB5nWHS59gawQqAQAAACJRIFosLPW1LPMfg60ujaY/8DGD7Nj2CcdRCuikjgORCgdXAAAAAAABASsA8gUqAQAAACJRIFosLPW1LPMfg60ujaY/8DGD7Nj2CcdRCuikjgORCgdXAAAiBwL+NJBkyY1uKoU/o8mxK9izBKGcGVxg76fuI5MEbT+iMhkAdystp1YAAIABAACAAAAAgAEAAAAAAAAAAA==",
    ),
    # PSBT With PSBT_IN_TAP_SCRIPT_SIG key that is too long (incorrectly
    # serialized as compressed DER)
    (
        "Invalid length 65 of the public key and leaf hash",
        "cHNidP8BAF4CAAAAAZvUh2UjC/mnLmYgAflyVW5U8Mb5f+tWvLVgDYF/aZUmAQAAAAD/////AUjmBSoBAAAAIlEgAw2k/OT32yjCyylRYx4ANxOFZZf+ljiCy1AOaBEsymMAAAAAAAEBKwDyBSoBAAAAIlEgwiR++/2SrEf29AuNQtFpF1oZ+p+hDkol1/NetN2FtpJCFAIssTrGgkjegGqmo2Wc88A+toIdCcgRSk6Gj+vehlu20s2XDhX1P8DIL5UP1WD/qRm3YXK+AXNoqJkTrwdPQAsJQIl1aqNznMxonsD886NgvjLMC1mxbpOh6LtGBXJrLKej/3BsQXZkljKyzGjh+RK4pXjjcZzncQiFx6lm9JvNQ8sAAA==",
    ),
    # PSBT With PSBT_IN_TAP_SCRIPT_SIG signature that is too long
    (
        "Invalid length 66 of a taproot script path signature",
        "cHNidP8BAF4CAAAAAZvUh2UjC/mnLmYgAflyVW5U8Mb5f+tWvLVgDYF/aZUmAQAAAAD/////AUjmBSoBAAAAIlEgAw2k/OT32yjCyylRYx4ANxOFZZf+ljiCy1AOaBEsymMAAAAAAAEBKwDyBSoBAAAAIlEgwiR++/2SrEf29AuNQtFpF1oZ+p+hDkol1/NetN2FtpJBFCyxOsaCSN6AaqajZZzzwD62gh0JyBFKToaP696GW7bSzZcOFfU/wMgvlQ/VYP+pGbdhcr4Bc2iomROvB09ACwlCiXVqo3OczGiewPzzo2C+MswLWbFuk6Hou0YFcmssp6P/cGxBdmSWMrLMaOH5ErileONxnOdxCIXHqWb0m81DywEBAAA=",
    ),
    # PSBT With PSBT_IN_TAP_SCRIPT_SIG signature that is too short
    (
        "Invalid length 63 of a taproot script path signature",
        "cHNidP8BAF4CAAAAAZvUh2UjC/mnLmYgAflyVW5U8Mb5f+tWvLVgDYF/aZUmAQAAAAD/////AUjmBSoBAAAAIlEgAw2k/OT32yjCyylRYx4ANxOFZZf+ljiCy1AOaBEsymMAAAAAAAEBKwDyBSoBAAAAIlEgwiR++/2SrEf29AuNQtFpF1oZ+p+hDkol1/NetN2FtpJBFCyxOsaCSN6AaqajZZzzwD62gh0JyBFKToaP696GW7bSzZcOFfU/wMgvlQ/VYP+pGbdhcr4Bc2iomROvB09ACwk/iXVqo3OczGiewPzzo2C+MswLWbFuk6Hou0YFcmssp6P/cGxBdmSWMrLMaOH5ErileONxnOdxCIXHqWb0m81DAAA=",
    ),
    # PSBT With PSBT_IN_TAP_LEAF_SCRIPT Control block that is too long
    (
        "Invalid length 98 of a control block",
        "cHNidP8BAF4CAAAAAZvUh2UjC/mnLmYgAflyVW5U8Mb5f+tWvLVgDYF/aZUmAQAAAAD/////AUjmBSoBAAAAIlEgAw2k/OT32yjCyylRYx4ANxOFZZf+ljiCy1AOaBEsymMAAAAAAAEBKwDyBSoBAAAAIlEgwiR++/2SrEf29AuNQtFpF1oZ+p+hDkol1/NetN2FtpJjFcFQkpt0waBJVLeLS2A16XpeB4paDyjsltVHv+6azoA6wG99YgWelJehpKJnVp2YdtpgEBr/OONSm5uTnOf5GulwEV8uSQr3zEXE94UR82BXzlxaXFYyWin7RN/CA/NW4fgAIyAssTrGgkjegGqmo2Wc88A+toIdCcgRSk6Gj+vehlu20qzAAAA=",
    ),
    # PSBT With PSBT_IN_TAP_LEAF_SCRIPT Control block that is too short
    (
        "Invalid length 96 of a control block",
        "cHNidP8BAF4CAAAAAZvUh2UjC/mnLmYgAflyVW5U8Mb5f+tWvLVgDYF/aZUmAQAAAAD/////AUjmBSoBAAAAIlEgAw2k/OT32yjCyylRYx4ANxOFZZf+ljiCy1AOaBEsymMAAAAAAAEBKwDyBSoBAAAAIlEgwiR++/2SrEf29AuNQtFpF1oZ+p+hDkol1/NetN2FtpJhFcFQkpt0waBJVLeLS2A16XpeB4paDyjsltVHv+6azoA6wG99YgWelJehpKJnVp2YdtpgEBr/OONSm5uTnOf5GulwEV8uSQr3zEXE94UR82BXzlxaXFYyWin7RN/CA/NW4SMgLLE6xoJI3oBqpqNlnPPAPraCHQnIEUpOho/r3oZbttKswAAA",
    ),
]


# ---------------------------------------------------------------------------
# Valid PSBTs
# ---------------------------------------------------------------------------

VALID_PSBTS = {
    # PSBT with one P2TR key only input with internal key and its derivation path
    "key_path": (
        "cHNidP8BAFICAAAAASd0Srq/MCf+DWzyOpbu4u+xiO9SMBlUWFiD5ptmJLJCAAAAAAD/////AUjmBSoBAAAAFgAUdo4e60z0IIZgM/gKzv8PlyB0SWkAAAAAAAEBKwDyBSoBAAAAIlEgWiws9bUs8x+DrS6Npj/wMYPs2PYJx1EK6KSOA5EKB1chFv40kGTJjW4qhT+jybEr2LMEoZwZXGDvp+4jkwRtP6IyGQB3Ky2nVgAAgAEAAIAAAACAAQAAAAAAAAABFyD+NJBkyY1uKoU/o8mxK9izBKGcGVxg76fuI5MEbT+iMgAiAgNrdyptt02HU8mKgnlY3mx4qzMSEJ830+AwRIQkLs5z2Bh3Ky2nVAAAgAEAAIAAAACAAAAAAAAAAAAA"
    ),
    # PSBT with one P2TR key only input with internal key, its derivation path,
    # and signature
    "key_path_signed": (
        "cHNidP8BAFICAAAAASd0Srq/MCf+DWzyOpbu4u+xiO9SMBlUWFiD5ptmJLJCAAAAAAD/////AUjmBSoBAAAAFgAUdo4e60z0IIZgM/gKzv8PlyB0SWkAAAAAAAEBKwDyBSoBAAAAIlEgWiws9bUs8x+DrS6Npj/wMYPs2PYJx1EK6KSOA5EKB1cBE0C7U+yRe62dkGrxuocYHEi4as5aritTYFpyXKdGJWMUdvxvW67a9PLuD0d/NvWPOXDVuCc7fkl7l68uPxJcl680IRb+NJBkyY1uKoU/o8mxK9izBKGcGVxg76fuI5MEbT+iMhkAdystp1YAAIABAACAAAAAgAEAAAAAAAAAARcg/jSQZMmNbiqFP6PJsSvYswShnBlcYO+n7iOTBG0/ojIAIgIDa3cqbbdNh1PJioJ5WN5seKszEhCfN9PgMESEJC7Oc9gYdystp1QAAIABAACAAAAAgAAAAAAAAAAAAA=="
    ),
    # PSBT with one P2TR key only output with internal key and its derivation path
    "key_path_output": (
        "cHNidP8BAF4CAAAAASd0Srq/MCf+DWzyOpbu4u+xiO9SMBlUWFiD5ptmJLJCAAAAAAD/////AUjmBSoBAAAAIlEgg2mORYxmZOFZXXXaJZfeHiLul9eY5wbEwKS1qYI810MAAAAAAAEBKwDyBSoBAAAAIlEgWiws9bUs8x+DrS6Npj/wMYPs2PYJx1EK6KSOA5EKB1chFv40kGTJjW4qhT+jybEr2LMEoZwZXGDvp+4jkwRtP6IyGQB3Ky2nVgAAgAEAAIAAAACAAQAAAAAAAAABFyD+NJBkyY1uKoU/o8mxK9izBKGcGVxg76fuI5MEbT+iMgABBSARJNp67JLM0GyVRWJkf0N7E4uVchqEvivyJ2u92rPmcSEHESTaeuySzNBslUViZH9DexOLlXIahL4r8idrvdqz5nEZAHcrLadWAACAAQAAgAAAAIAAAAAABQAAAAA="
    ),
    # PSBT with one P2TR script path only input with dummy internal key, scripts,
    # derivation paths for keys in the scripts, and merkle root
    "script_path": (
        "cHNidP8BAF4CAAAAAZvUh2UjC/mnLmYgAflyVW5U8Mb5f+tWvLVgDYF/aZUmAQAAAAD/////AUjmBSoBAAAAIlEgg2mORYxmZOFZXXXaJZfeHiLul9eY5wbEwKS1qYI810MAAAAAAAEBKwDyBSoBAAAAIlEgwiR++/2SrEf29AuNQtFpF1oZ+p+hDkol1/NetN2FtpJiFcFQkpt0waBJVLeLS2A16XpeB4paDyjsltVHv+6azoA6wG99YgWelJehpKJnVp2YdtpgEBr/OONSm5uTnOf5GulwEV8uSQr3zEXE94UR82BXzlxaXFYyWin7RN/CA/NW4fgjICyxOsaCSN6AaqajZZzzwD62gh0JyBFKToaP696GW7bSrMBCFcFQkpt0waBJVLeLS2A16XpeB4paDyjsltVHv+6azoA6wJfG5v6l/3FP9XJEmZkIEOQG6YqhD1v35fZ4S8HQqabOIyBDILC/FvARtT6nvmFZJKp/J+XSmtIOoRVdhIZ2w7rRsqzAYhXBUJKbdMGgSVS3i0tgNel6XgeKWg8o7JbVR7/ums6AOsDNlw4V9T/AyC+VD9Vg/6kZt2FyvgFzaKiZE68HT0ALCRFfLkkK98xFxPeFEfNgV85cWlxWMlop+0TfwgPzVuH4IyD6D3o87zsdDAps59JuF62gsuXJLRnvrUi0GFnLikUcqazAIRYssTrGgkjegGqmo2Wc88A+toIdCcgRSk6Gj+vehlu20jkBzZcOFfU/wMgvlQ/VYP+pGbdhcr4Bc2iomROvB09ACwl3Ky2nVgAAgAEAAIACAACAAAAAAAAAAAAhFkMgsL8W8BG1Pqe+YVkkqn8n5dKa0g6hFV2EhnbDutGyOQERXy5JCvfMRcT3hRHzYFfOXFpcVjJaKftE38ID81bh+HcrLadWAACAAQAAgAEAAIAAAAAAAAAAACEWUJKbdMGgSVS3i0tgNel6XgeKWg8o7JbVR7/ums6AOsAFAHxGHl0hFvoPejzvOx0MCmzn0m4XraCy5cktGe+tSLQYWcuKRRypOQFvfWIFnpSXoaSiZ1admHbaYBAa/zjjUpubk5zn+RrpcHcrLadWAACAAQAAgAMAAIAAAAAAAAAAAAEXIFCSm3TBoElUt4tLYDXpel4HiloPKOyW1Ue/7prOgDrAARgg8DYuL3Wm9CClvePrIh2WrmcgzyX4GJDJWx13WstRXmUAAQUgESTaeuySzNBslUViZH9DexOLlXIahL4r8idrvdqz5nEhBxEk2nrskszQbJVFYmR/Q3sTi5VyGoS+K/Ina73as+ZxGQB3Ky2nVgAAgAEAAIAAAACAAAAAAAUAAAAA"
    ),
    # PSBT with one P2TR script path only output with dummy internal key, taproot
    # tree, and script key derivation paths
    "script_path_output": (
        "cHNidP8BAF4CAAAAASd0Srq/MCf+DWzyOpbu4u+xiO9SMBlUWFiD5ptmJLJCAAAAAAD/////AUjmBSoBAAAAIlEgCoy9yG3hzhwPnK6yLW33ztNoP+Qj4F0eQCqHk0HW9vUAAAAAAAEBKwDyBSoBAAAAIlEgWiws9bUs8x+DrS6Npj/wMYPs2PYJx1EK6KSOA5EKB1chFv40kGTJjW4qhT+jybEr2LMEoZwZXGDvp+4jkwRtP6IyGQB3Ky2nVgAAgAEAAIAAAACAAQAAAAAAAAABFyD+NJBkyY1uKoU/o8mxK9izBKGcGVxg76fuI5MEbT+iMgABBSBQkpt0waBJVLeLS2A16XpeB4paDyjsltVHv+6azoA6wAEGbwLAIiBzblcpAP4SUliaIUPI88efcaBBLSNTr3VelwHHgmlKAqwCwCIgYxxfO1gyuPvev7GXBM7rMjwh9A96JPQ9aO8MwmsSWWmsAcAiIET6pJoDON5IjI3//s37bzKfOAvVZu8gyN9tgT6rHEJzrCEHRPqkmgM43kiMjf/+zftvMp84C9Vm7yDI322BPqscQnM5AfBreYuSoQ7ZqdC7/Trxc6U7FhfaOkFZygCCFs2Fay4Odystp1YAAIABAACAAQAAgAAAAAADAAAAIQdQkpt0waBJVLeLS2A16XpeB4paDyjsltVHv+6azoA6wAUAfEYeXSEHYxxfO1gyuPvev7GXBM7rMjwh9A96JPQ9aO8MwmsSWWk5ARis5AmIl4Xg6nDO67jhyokqenjq7eDy4pbPQ1lhqPTKdystp1YAAIABAACAAgAAgAAAAAADAAAAIQdzblcpAP4SUliaIUPI88efcaBBLSNTr3VelwHHgmlKAjkBKaW0kVCQFi11mv0/4Pk/ozJgVtC0CIy5M8rngmy42Cx3Ky2nVgAAgAEAAIADAACAAAAAAAMAAAAA"
    ),
    # PSBT with one P2TR script path only input with dummy internal key, scripts,
    # script key derivation paths, merkle root, and script path signatures
    "script_path_signed": (
        "cHNidP8BAF4CAAAAAZvUh2UjC/mnLmYgAflyVW5U8Mb5f+tWvLVgDYF/aZUmAQAAAAD/////AUjmBSoBAAAAIlEgg2mORYxmZOFZXXXaJZfeHiLul9eY5wbEwKS1qYI810MAAAAAAAEBKwDyBSoBAAAAIlEgwiR++/2SrEf29AuNQtFpF1oZ+p+hDkol1/NetN2FtpJBFCyxOsaCSN6AaqajZZzzwD62gh0JyBFKToaP696GW7bSzZcOFfU/wMgvlQ/VYP+pGbdhcr4Bc2iomROvB09ACwlAv4GNl1fW/+tTi6BX+0wfxOD17xhudlvrVkeR4Cr1/T1eJVHU404z2G8na4LJnHmu0/A5Wgge/NLMLGXdfmk9eUEUQyCwvxbwEbU+p75hWSSqfyfl0prSDqEVXYSGdsO60bIRXy5JCvfMRcT3hRHzYFfOXFpcVjJaKftE38ID81bh+EDh8atvq/omsjbyGDNxncHUKKt2jYD5H5mI2KvvR7+4Y7sfKlKfdowV8AzjTsKDzcB+iPhCi+KPbvZAQ8MpEYEaQRT6D3o87zsdDAps59JuF62gsuXJLRnvrUi0GFnLikUcqW99YgWelJehpKJnVp2YdtpgEBr/OONSm5uTnOf5GulwQOwfA3kgZGHIM0IoVCMyZwirAx8NpKJT7kWq+luMkgNNi2BUkPjNE+APmJmJuX4hX6o28S3uNpPS2szzeBwXV/ZiFcFQkpt0waBJVLeLS2A16XpeB4paDyjsltVHv+6azoA6wG99YgWelJehpKJnVp2YdtpgEBr/OONSm5uTnOf5GulwEV8uSQr3zEXE94UR82BXzlxaXFYyWin7RN/CA/NW4fgjICyxOsaCSN6AaqajZZzzwD62gh0JyBFKToaP696GW7bSrMBCFcFQkpt0waBJVLeLS2A16XpeB4paDyjsltVHv+6azoA6wJfG5v6l/3FP9XJEmZkIEOQG6YqhD1v35fZ4S8HQqabOIyBDILC/FvARtT6nvmFZJKp/J+XSmtIOoRVdhIZ2w7rRsqzAYhXBUJKbdMGgSVS3i0tgNel6XgeKWg8o7JbVR7/ums6AOsDNlw4V9T/AyC+VD9Vg/6kZt2FyvgFzaKiZE68HT0ALCRFfLkkK98xFxPeFEfNgV85cWlxWMlop+0TfwgPzVuH4IyD6D3o87zsdDAps59JuF62gsuXJLRnvrUi0GFnLikUcqazAIRYssTrGgkjegGqmo2Wc88A+toIdCcgRSk6Gj+vehlu20jkBzZcOFfU/wMgvlQ/VYP+pGbdhcr4Bc2iomROvB09ACwl3Ky2nVgAAgAEAAIACAACAAAAAAAAAAAAhFkMgsL8W8BG1Pqe+YVkkqn8n5dKa0g6hFV2EhnbDutGyOQERXy5JCvfMRcT3hRHzYFfOXFpcVjJaKftE38ID81bh+HcrLadWAACAAQAAgAEAAIAAAAAAAAAAACEWUJKbdMGgSVS3i0tgNel6XgeKWg8o7JbVR7/ums6AOsAFAHxGHl0hFvoPejzvOx0MCmzn0m4XraCy5cktGe+tSLQYWcuKRRypOQFvfWIFnpSXoaSiZ1admHbaYBAa/zjjUpubk5zn+RrpcHcrLadWAACAAQAAgAMAAIAAAAAAAAAAAAEXIFCSm3TBoElUt4tLYDXpel4HiloPKOyW1Ue/7prOgDrAARgg8DYuL3Wm9CClvePrIh2WrmcgzyX4GJDJWx13WstRXmUAAQUgESTaeuySzNBslUViZH9DexOLlXIahL4r8idrvdqz5nEhBxEk2nrskszQbJVFYmR/Q3sTi5VyGoS+K/Ina73as+ZxGQB3Ky2nVgAAgAEAAIAAAACAAAAAAAUAAAAA"
    ),
}


class TestBIP371Vectors(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        setup("testnet")
        cls.psbts = {
            name: PSBT.from_base64(psbt_b64) for name, psbt_b64 in VALID_PSBTS.items()
        }

    def test_invalid_psbts(self):
        for i, (error, psbt_b64) in enumerate(INVALID_PSBTS):
            with self.subTest(vector=i, error=error):
                with self.assertRaisesRegex(ValueError, error):
                    PSBT.from_base64(psbt_b64)

    def test_valid_psbts(self):
        for name, psbt_b64 in VALID_PSBTS.items():
            with self.subTest(vector=name):
                psbt = PSBT.from_base64(psbt_b64)
                # none of the taproot fields must be left as unknown
                for psi_or_pso in psbt.inputs + psbt.outputs:
                    self.assertEqual(psi_or_pso.unknown, {})
                # they are in the order that the library writes them
                self.assertEqual(psbt.to_bytes(), base64.b64decode(psbt_b64))

    def test_other_version(self):
        # taproot fields are the same in both versions
        for name, psbt in self.psbts.items():
            with self.subTest(vector=name):
                v2 = PSBT.from_bytes(psbt.to_version(2).to_bytes())
                self.assertEqual(v2.version, 2)
                self.assertEqual(v2.to_version(0).to_base64(), VALID_PSBTS[name])

    def test_key_path_fields(self):
        psi = self.psbts["key_path"].inputs[0]
        # the output has no scripts, so the key is tweaked just with itself
        self.assertIsNone(psi.tap_merkle_root)
        internal_key = PublicKey.from_hex(b_to_h(psi.tap_internal_key))
        self.assertEqual(
            psi.witness_utxo.script_pubkey.to_hex(),
            internal_key.get_taproot_address().to_script_pub_key().to_hex(),
        )
        # the internal key has no leaf hashes; its path is m/86'/1'/0'/1/0
        h = 0x80000000
        self.assertEqual(
            psi.tap_bip32_derivs,
            {psi.tap_internal_key: ([], h_to_b("772b2da7"), [86 + h, 1 + h, h, 1, 0])},
        )

    def test_script_path_fields(self):
        psi = self.psbts["script_path"].inputs[0]
        output_key = h_to_b(psi.witness_utxo.script_pubkey.script[1])
        internal_key = PublicKey.from_hex(b_to_h(psi.tap_internal_key))
        self.assertEqual(
            internal_key.to_taproot_hex(psi.tap_merkle_root)[0], b_to_h(output_key)
        )
        # every control block must prove that the output has its script
        self.assertEqual(len(psi.tap_leaf_scripts), 3)
        for control_block, (script, leaf_version) in psi.tap_leaf_scripts.items():
            self.assertEqual(leaf_version, 0xC0)
            key, is_odd = _get_control_block_output(control_block, script)
            self.assertEqual(key, output_key)
            self.assertEqual(control_block[0], leaf_version + is_odd)
            # and the key of the script must have the hash of its leaf
            leaf_hashes, _, _ = psi.tap_bip32_derivs[h_to_b(script.script[0])]
            self.assertEqual(leaf_hashes, [tapleaf_tagged_hash(script)])

    def test_updater_makes_the_same_fields(self):
        psi = self.psbts["script_path"].inputs[0]
        pso = self.psbts["script_path_output"].outputs[0]
        # the scripts are at depths 2, 2 and 1
        self.assertEqual([leaf[0] for leaf in pso.tap_tree], [2, 2, 1])
        a, b, c = [script for _, _, script in pso.tap_tree]
        scripts = [[a, b], c]

        output = PSBT.from_base64(VALID_PSBTS["script_path_output"])
        output.outputs[0].tap_internal_key = output.outputs[0].tap_tree = None
        output.update_taproot_output(
            0, PublicKey.from_hex(b_to_h(pso.tap_internal_key)), scripts
        )
        self.assertEqual(output.to_base64(), VALID_PSBTS["script_path_output"])

        # the input has other scripts in the same tree; the longer control
        # blocks are the ones of the deeper scripts
        leaves = sorted(psi.tap_leaf_scripts.items(), key=lambda leaf: -len(leaf[0]))
        d, e, f = [script for _, (script, _) in leaves]
        spend = PSBT.from_base64(VALID_PSBTS["script_path"])
        spend.inputs[0].tap_internal_key = spend.inputs[0].tap_merkle_root = None
        spend.inputs[0].tap_leaf_scripts = {}
        spend.update_taproot_input(
            0, PublicKey.from_hex(b_to_h(psi.tap_internal_key)), [[d, e], f]
        )
        new_psi = spend.inputs[0]
        self.assertEqual(new_psi.tap_internal_key, psi.tap_internal_key)
        self.assertEqual(new_psi.tap_merkle_root, psi.tap_merkle_root)
        self.assertEqual(
            {k: (s.to_hex(), v) for k, (s, v) in new_psi.tap_leaf_scripts.items()},
            {k: (s.to_hex(), v) for k, (s, v) in psi.tap_leaf_scripts.items()},
        )

    def test_key_path_signature(self):
        psbt = self.psbts["key_path_signed"]
        psi = psbt.inputs[0]
        script_pubkey = psi.witness_utxo.script_pubkey
        digest = psbt.tx.get_transaction_taproot_digest(
            0, [script_pubkey], [psi.witness_utxo.amount], sighash=0
        )
        output_key = h_to_b(script_pubkey.script[1])
        self.assertTrue(schnorr_verify(digest, output_key, psi.tap_key_sig))

        final = PSBT.from_bytes(psbt.to_bytes())
        final.finalize()
        self.assertEqual(final.inputs[0].final_scriptwitness, [psi.tap_key_sig])

    def test_script_path_signatures(self):
        psbt = self.psbts["script_path_signed"]
        psi = psbt.inputs[0]
        scripts = {
            tapleaf_tagged_hash(script): (control_block, script)
            for control_block, (script, _) in psi.tap_leaf_scripts.items()
        }
        self.assertEqual(len(psi.tap_script_sigs), 3)
        for (pubkey, leaf_hash), sig in psi.tap_script_sigs.items():
            digest = psbt.tx.get_transaction_taproot_digest(
                0,
                [psi.witness_utxo.script_pubkey],
                [psi.witness_utxo.amount],
                ext_flag=1,
                script=scripts[leaf_hash][1],
                sighash=0,
            )
            self.assertTrue(schnorr_verify(digest, pubkey, sig))

        # any script is enough, so use the one with the smallest control block
        final = PSBT.from_bytes(psbt.to_bytes())
        final.finalize()
        sig, script_bytes, control_block = final.inputs[0].final_scriptwitness
        self.assertEqual(control_block, min(psi.tap_leaf_scripts, key=len))
        script = psi.tap_leaf_scripts[control_block][0]
        self.assertEqual(script_bytes, script.to_bytes())
        pubkey = h_to_b(script.script[0])
        leaf_hash = tapleaf_tagged_hash(script)
        self.assertEqual(sig, psi.tap_script_sigs[(pubkey, leaf_hash)])


if __name__ == "__main__":
    unittest.main()
