"""
/*
 * This file is part of the Pico Fido distribution (https://github.com/polhenarejos/pico-fido).
 * Copyright (c) 2026 Pol Henarejos.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */
"""

import os

import pytest
from fido2 import cbor
from fido2.ctap import CtapError
from fido2.ctap2.base import Ctap2


MLDSA_SIZES = {
    -48: (1312, 2420),
    -49: (1952, 3309),
    -50: (2592, 4627),
}
NIST_STRICT_ALGORITHMS = [*MLDSA_SIZES, -52, -36, -51, -35, -53]
NIST_STRICT_256_BIT_ALGORITHMS = [-7, -9, -8, -19, -47, -265]


def _advertised_mldsa_algorithms(info):
    return {
        item["alg"]
        for item in info.algorithms
        if item.get("type") == "public-key" and item.get("alg") in MLDSA_SIZES
    }


def _ordered_mldsa_algorithms(info):
    advertised = _advertised_mldsa_algorithms(info)
    return [algorithm for algorithm in MLDSA_SIZES if algorithm in advertised]


def _make_credential_request(rp_id, key_params, options=None, client_data_hash=None):
    request = {
        1: client_data_hash if client_data_hash is not None else os.urandom(32),
        2: {"id": rp_id, "name": "ML-DSA test RP"},
        3: {"id": os.urandom(16), "name": "mldsa-user", "displayName": "ML-DSA user"},
        4: key_params,
    }
    if options is not None:
        request[7] = options
    return request


def _credential_id_and_cose_key(auth_data):
    assert auth_data[32] & 0x40
    credential_id_len = int.from_bytes(auth_data[53:55], "big")
    credential_id_start = 55
    credential_id_end = credential_id_start + credential_id_len
    assert credential_id_end < len(auth_data)
    return auth_data[credential_id_start:credential_id_end], cbor.decode(auth_data[credential_id_end:])


def _is_emulator(device):
    connection = getattr(device.dev, "_connection", None)
    return connection is not None and connection.__class__.__module__.endswith(".emulation")


@pytest.fixture(scope="module")
def mldsa44_credential(device, info):
    if -48 not in _advertised_mldsa_algorithms(info):
        pytest.skip("ML-DSA-44 is disabled")
    rp_id = "mldsa-negative.example.com"
    ctap = device.client()._backend.ctap2
    response = ctap.send_cbor(
        Ctap2.CMD.MAKE_CREDENTIAL,
        _make_credential_request(rp_id, [{"type": "public-key", "alg": -48}]),
    )
    credential_id, cose_key = _credential_id_and_cose_key(response[2])
    assert cose_key[1] == 7
    assert cose_key[3] == -48
    return rp_id, credential_id


def test_get_info_advertises_enabled_mldsa_modes(info):
    expected = _ordered_mldsa_algorithms(info)
    advertised_entries = [
        item["alg"]
        for item in info.algorithms
        if item.get("type") == "public-key" and item.get("alg") in MLDSA_SIZES
    ]
    algorithms = [item["alg"] for item in info.algorithms if item.get("type") == "public-key"]
    assert advertised_entries == expected
    assert algorithms[:len(expected)] == expected


def test_nist_strict_get_info_advertises_only_strict_algorithms(info):
    algorithms = [item["alg"] for item in info.algorithms if item.get("type") == "public-key"]
    if not set(algorithms).issubset(NIST_STRICT_ALGORITHMS):
        pytest.skip("NIST_STRICT is disabled")
    mldsa_algorithms = [algorithm for algorithm in algorithms if algorithm in MLDSA_SIZES]
    assert mldsa_algorithms == _ordered_mldsa_algorithms(info)
    assert algorithms[:len(mldsa_algorithms)] == mldsa_algorithms


@pytest.mark.parametrize("algorithm", NIST_STRICT_256_BIT_ALGORITHMS)
def test_nist_strict_rejects_256_bit_make_credential_algorithms(device, info, algorithm):
    advertised = {item["alg"] for item in info.algorithms if item.get("type") == "public-key"}
    if not advertised.issubset(NIST_STRICT_ALGORITHMS):
        pytest.skip("NIST_STRICT is disabled")
    ctap = device.client()._backend.ctap2
    with pytest.raises(CtapError) as error:
        ctap.send_cbor(
            Ctap2.CMD.MAKE_CREDENTIAL,
            _make_credential_request(
                f"nist-strict-{abs(algorithm)}.example.com",
                [{"type": "public-key", "alg": algorithm}],
            ),
        )
    assert error.value.code == CtapError.ERR.UNSUPPORTED_ALGORITHM


@pytest.mark.parametrize("algorithm", sorted(MLDSA_SIZES))
def test_make_credential_rejects_disabled_mldsa_modes(device, info, algorithm):
    if algorithm in _advertised_mldsa_algorithms(info):
        pytest.skip("ML-DSA mode is enabled")
    ctap = device.client()._backend.ctap2
    with pytest.raises(CtapError) as error:
        ctap.send_cbor(
            Ctap2.CMD.MAKE_CREDENTIAL,
            _make_credential_request(
                f"mldsa-disabled-{abs(algorithm)}.example.com",
                [{"type": "public-key", "alg": algorithm}],
            ),
        )
    assert error.value.code == CtapError.ERR.UNSUPPORTED_ALGORITHM


@pytest.mark.parametrize("algorithm", sorted(MLDSA_SIZES))
def test_mldsa_make_credential_and_get_assertion(device, info, algorithm):
    advertised = _advertised_mldsa_algorithms(info)
    if algorithm not in advertised:
        pytest.skip("ML-DSA mode is disabled")

    public_key_size, signature_size = MLDSA_SIZES[algorithm]
    rp_id = f"mldsa-{abs(algorithm)}.example.com"
    ctap = device.client()._backend.ctap2
    make_credential = ctap.send_cbor(
        Ctap2.CMD.MAKE_CREDENTIAL,
        _make_credential_request(rp_id, [{"type": "public-key", "alg": algorithm}]),
    )

    auth_data = make_credential[2]
    assert make_credential[3]["alg"] == algorithm
    assert len(make_credential[3]["sig"]) == signature_size
    credential_id, cose_key = _credential_id_and_cose_key(auth_data)
    assert cose_key[1] == 7
    assert cose_key[3] == algorithm
    assert len(cose_key[-1]) == public_key_size

    assertion = ctap.send_cbor(
        Ctap2.CMD.GET_ASSERTION,
        {
            1: rp_id,
            2: os.urandom(32),
            3: [{"type": "public-key", "id": credential_id}],
        },
    )
    assert len(assertion[3]) == signature_size


def test_mldsa_algorithm_selection_skips_unsupported_entries(device, info):
    enabled_algorithms = _ordered_mldsa_algorithms(info)
    if not enabled_algorithms:
        pytest.skip("all ML-DSA modes are disabled")
    algorithm = enabled_algorithms[0]
    disabled_algorithm = next((alg for alg in MLDSA_SIZES if alg not in enabled_algorithms), None)
    key_params = [{"type": "public-key", "alg": -1000}]
    if disabled_algorithm is not None:
        key_params.append({"type": "public-key", "alg": disabled_algorithm})
    key_params.append({"type": "public-key", "alg": algorithm})
    ctap = device.client()._backend.ctap2
    response = ctap.send_cbor(
        Ctap2.CMD.MAKE_CREDENTIAL,
        _make_credential_request(
            "mldsa-algorithm-selection.example.com",
            key_params,
        ),
    )

    assert response[3]["alg"] == algorithm
    _, cose_key = _credential_id_and_cose_key(response[2])
    assert cose_key[3] == algorithm


@pytest.mark.parametrize(
    "reverse_order",
    [False, True],
)
def test_mldsa_make_credential_uses_first_supported_algorithm(device, info, reverse_order):
    enabled_algorithms = _ordered_mldsa_algorithms(info)
    if len(enabled_algorithms) < 2:
        pytest.skip("fewer than two ML-DSA modes are enabled")
    first, second = enabled_algorithms[:2]
    algorithm_order = (second, first) if reverse_order else (first, second)
    key_params = [{"type": "public-key", "alg": algorithm} for algorithm in algorithm_order]
    selected_algorithm = key_params[0]["alg"]
    ctap = device.client()._backend.ctap2
    response = ctap.send_cbor(
        Ctap2.CMD.MAKE_CREDENTIAL,
        _make_credential_request("mldsa-preference.example.com", key_params),
    )

    assert response[3]["alg"] == selected_algorithm
    _, cose_key = _credential_id_and_cose_key(response[2])
    assert cose_key[3] == selected_algorithm


@pytest.mark.parametrize(
    ("parameter_count", "expected_error"),
    [
        (16, CtapError.ERR.UNSUPPORTED_ALGORITHM),
        (17, CtapError.ERR.LIMIT_EXCEEDED),
    ],
)
def test_mldsa_make_credential_enforces_parameter_list_limit(device, parameter_count, expected_error):
    key_params = [{"type": "public-key", "alg": -1000 - index} for index in range(parameter_count)]
    ctap = device.client()._backend.ctap2
    with pytest.raises(CtapError) as error:
        ctap.send_cbor(
            Ctap2.CMD.MAKE_CREDENTIAL,
            _make_credential_request("mldsa-parameter-limit.example.com", key_params),
        )

    assert error.value.code == expected_error


@pytest.mark.parametrize(
    ("key_params", "expected_error"),
    [
        ([], CtapError.ERR.UNSUPPORTED_ALGORITHM),
        ([{"type": "public-key", "alg": -1000}], CtapError.ERR.UNSUPPORTED_ALGORITHM),
        ([{"type": "unsupported", "alg": -48}], CtapError.ERR.UNSUPPORTED_ALGORITHM),
        ([{"type": "public-key", "alg": "-48"}], CtapError.ERR.CBOR_UNEXPECTED_TYPE),
    ],
)
def test_mldsa_make_credential_rejects_invalid_algorithm_parameters(device, key_params, expected_error):
    ctap = device.client()._backend.ctap2
    with pytest.raises(CtapError) as error:
        ctap.send_cbor(
            Ctap2.CMD.MAKE_CREDENTIAL,
            _make_credential_request("mldsa-invalid-parameters.example.com", key_params),
        )

    assert error.value.code == expected_error


@pytest.mark.parametrize(
    ("key_params", "expected_error"),
    [
        ([{"alg": -48}], CtapError.ERR.INVALID_CBOR),
        ([{"type": "public-key"}], CtapError.ERR.INVALID_CBOR),
        ([{"type": 7, "alg": -48}], CtapError.ERR.CBOR_UNEXPECTED_TYPE),
    ],
)
def test_mldsa_make_credential_rejects_malformed_parameter_entries(device, key_params, expected_error):
    ctap = device.client()._backend.ctap2
    with pytest.raises(CtapError) as error:
        ctap.send_cbor(
            Ctap2.CMD.MAKE_CREDENTIAL,
            _make_credential_request("mldsa-malformed-parameters.example.com", key_params),
        )

    assert error.value.code == expected_error


def test_mldsa_make_credential_requires_parameter_list(device):
    request = _make_credential_request(
        "mldsa-missing-parameters.example.com",
        [{"type": "public-key", "alg": -48}],
    )
    del request[4]
    ctap = device.client()._backend.ctap2
    with pytest.raises(CtapError) as error:
        ctap.send_cbor(Ctap2.CMD.MAKE_CREDENTIAL, request)

    assert error.value.code == CtapError.ERR.MISSING_PARAMETER


def test_mldsa_make_credential_rejects_non_array_parameter_list(device):
    ctap = device.client()._backend.ctap2
    with pytest.raises(CtapError) as error:
        ctap.send_cbor(
            Ctap2.CMD.MAKE_CREDENTIAL,
            _make_credential_request(
                "mldsa-non-array-parameters.example.com",
                {"type": "public-key", "alg": -48},
            ),
        )

    assert error.value.code == CtapError.ERR.CBOR_UNEXPECTED_TYPE


def test_mldsa_make_credential_rejects_non_byte_string_client_data_hash(device):
    request = _make_credential_request(
        "mldsa-non-bytes-hash.example.com",
        [{"type": "public-key", "alg": -48}],
    )
    request[1] = "0" * 32
    ctap = device.client()._backend.ctap2
    with pytest.raises(CtapError) as error:
        ctap.send_cbor(Ctap2.CMD.MAKE_CREDENTIAL, request)

    assert error.value.code == CtapError.ERR.CBOR_UNEXPECTED_TYPE


@pytest.mark.parametrize("client_data_hash", [b"", b"\x00" * 31, b"\x00" * 33])
def test_mldsa_make_credential_rejects_invalid_client_data_hash(device, client_data_hash):
    ctap = device.client()._backend.ctap2
    with pytest.raises(CtapError) as error:
        ctap.send_cbor(
            Ctap2.CMD.MAKE_CREDENTIAL,
            _make_credential_request(
                "mldsa-invalid-hash.example.com",
                [{"type": "public-key", "alg": -48}],
                client_data_hash=client_data_hash,
            ),
        )

    assert error.value.code == CtapError.ERR.INVALID_LENGTH


def test_mldsa_get_assertion_rejects_wrong_rp(device, mldsa44_credential):
    rp_id, credential_id = mldsa44_credential
    ctap = device.client()._backend.ctap2
    with pytest.raises(CtapError) as error:
        ctap.send_cbor(
            Ctap2.CMD.GET_ASSERTION,
            {
                1: rp_id + ".invalid",
                2: os.urandom(32),
                3: [{"type": "public-key", "id": credential_id}],
            },
        )

    assert error.value.code == CtapError.ERR.NO_CREDENTIALS


def test_mldsa_get_assertion_rejects_corrupted_credential_id(device, mldsa44_credential):
    rp_id, credential_id = mldsa44_credential
    corrupted_id = bytearray(credential_id)
    corrupted_id[len(corrupted_id) // 2] ^= 1
    ctap = device.client()._backend.ctap2
    with pytest.raises(CtapError) as error:
        ctap.send_cbor(
            Ctap2.CMD.GET_ASSERTION,
            {
                1: rp_id,
                2: os.urandom(32),
                3: [{"type": "public-key", "id": bytes(corrupted_id)}],
            },
        )

    assert error.value.code == CtapError.ERR.NO_CREDENTIALS


@pytest.mark.parametrize("client_data_hash", [b"", b"\x00" * 31, b"\x00" * 33])
def test_mldsa_get_assertion_rejects_invalid_client_data_hash(device, mldsa44_credential, client_data_hash):
    rp_id, credential_id = mldsa44_credential
    ctap = device.client()._backend.ctap2
    with pytest.raises(CtapError) as error:
        ctap.send_cbor(
            Ctap2.CMD.GET_ASSERTION,
            {
                1: rp_id,
                2: client_data_hash,
                3: [{"type": "public-key", "id": credential_id}],
            },
        )

    assert error.value.code == CtapError.ERR.INVALID_LENGTH


def test_mldsa_get_assertion_rejects_non_byte_string_client_data_hash(device, mldsa44_credential):
    rp_id, _ = mldsa44_credential
    ctap = device.client()._backend.ctap2
    with pytest.raises(CtapError) as error:
        ctap.send_cbor(Ctap2.CMD.GET_ASSERTION, {1: rp_id, 2: "0" * 32})

    assert error.value.code == CtapError.ERR.CBOR_UNEXPECTED_TYPE


def test_mldsa_get_assertion_requires_client_data_hash(device, mldsa44_credential):
    rp_id, _ = mldsa44_credential
    ctap = device.client()._backend.ctap2
    with pytest.raises(CtapError) as error:
        ctap.send_cbor(Ctap2.CMD.GET_ASSERTION, {1: rp_id})

    assert error.value.code == CtapError.ERR.MISSING_PARAMETER


def test_mldsa_get_assertion_enforces_allow_list_limit(device, mldsa44_credential):
    rp_id, credential_id = mldsa44_credential
    ctap = device.client()._backend.ctap2
    allowed = [{"type": "public-key", "id": credential_id}]
    allowed.extend({"type": "public-key", "id": bytes([index])} for index in range(15))
    response = ctap.send_cbor(
        Ctap2.CMD.GET_ASSERTION,
        {1: rp_id, 2: os.urandom(32), 3: allowed},
    )
    assert response[1]["id"] == credential_id

    with pytest.raises(CtapError) as error:
        ctap.send_cbor(
            Ctap2.CMD.GET_ASSERTION,
            {
                1: "mldsa-allow-list-limit.example.com",
                2: os.urandom(32),
                3: [{"type": "public-key", "id": bytes([index])} for index in range(17)],
            },
        )

    assert error.value.code == CtapError.ERR.LIMIT_EXCEEDED


def test_mldsa87_discoverable_credential_can_be_asserted(device):
    if not _is_emulator(device):
        pytest.skip("this test stores a resident credential and requires the isolated emulator")

    algorithm = -50
    signature_size = MLDSA_SIZES[algorithm][1]
    rp_id = "mldsa-resident.example.com"
    ctap = device.client()._backend.ctap2
    make_credential = ctap.send_cbor(
        Ctap2.CMD.MAKE_CREDENTIAL,
        _make_credential_request(
            rp_id,
            [{"type": "public-key", "alg": algorithm}],
            options={"rk": True},
        ),
    )
    credential_id, cose_key = _credential_id_and_cose_key(make_credential[2])
    assert make_credential[3]["alg"] == algorithm
    assert cose_key[1] == 7
    assert cose_key[3] == algorithm
    assert len(cose_key[-1]) == MLDSA_SIZES[algorithm][0]

    assertion = ctap.send_cbor(
        Ctap2.CMD.GET_ASSERTION,
        {1: rp_id, 2: os.urandom(32)},
    )
    assert assertion[1]["id"] == credential_id
    assert len(assertion[3]) == signature_size
