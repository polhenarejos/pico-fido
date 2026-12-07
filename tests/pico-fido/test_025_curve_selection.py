"""
This file is part of the Pico Fido distribution (https://github.com/polhenarejos/pico-fido).
Copyright (c) 2026 Pol Henarejos.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, version 3.

This program is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <http://www.gnu.org/licenses/>.
"""

import os

import pytest
from fido2 import cbor
from fido2.ctap import CtapError
from fido2.ctap2.base import Ctap2


CURVE_ALGORITHM_ALIASES = {
    -9: -7,
    -19: -8,
}
CURVE_ALGORITHMS = [
    -36,
    -35,
    -7,
    -8,
    -53,
    -47,
    -265,
    -267,
    -268,
    *CURVE_ALGORITHM_ALIASES,
]


def _make_credential_request(rp_id, algorithm):
    return {
        1: os.urandom(32),
        2: {"id": rp_id, "name": "Curve selection test RP"},
        3: {"id": os.urandom(16), "name": "curve-user", "displayName": "Curve User"},
        4: [{"type": "public-key", "alg": algorithm}],
    }


def _cose_key_from_auth_data(auth_data):
    assert auth_data[32] & 0x40
    credential_id_length = int.from_bytes(auth_data[53:55], "big")
    cose_key_start = 55 + credential_id_length
    assert cose_key_start < len(auth_data)
    return cbor.decode(auth_data[cose_key_start:])


@pytest.mark.parametrize("algorithm", CURVE_ALGORITHMS)
def test_make_credential_obeys_phy_curve_selection(device, info, algorithm):
    advertised = {
        item["alg"]
        for item in info.algorithms
        if item.get("type") == "public-key"
    }
    selected_curve_algorithm = CURVE_ALGORITHM_ALIASES.get(algorithm, algorithm)
    rp_id = f"curve-selection-{abs(algorithm)}.example.com"
    request = _make_credential_request(rp_id, algorithm)
    ctap = device.client()._backend.ctap2

    if selected_curve_algorithm not in advertised:
        with pytest.raises(CtapError) as error:
            ctap.send_cbor(Ctap2.CMD.MAKE_CREDENTIAL, request)
        assert error.value.code == CtapError.ERR.UNSUPPORTED_ALGORITHM
        return

    response = ctap.send_cbor(Ctap2.CMD.MAKE_CREDENTIAL, request)
    cose_key = _cose_key_from_auth_data(response[2])
    assert cose_key[3] == algorithm
