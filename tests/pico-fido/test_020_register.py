"""
/*
 * This file is part of the Pico Fido distribution (https://github.com/polhenarejos/pico-fido).
 * Copyright (c) 2022 Pol Henarejos.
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


from fido2.client import CtapError
from fido2.cose import ES256, ES384, ES512, EdDSA
from fido2.hid import CTAPHID
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from utils import ES256K
import pytest


def test_register(device):
    device.reset()
    REGRes,AUTData = device.register()

def test_make_credential_counter_advances(device):
    device.reset()
    try:
        first = device.MC()['res']
        second = device.MC()['res']

        assert second.auth_data.counter == first.auth_data.counter + 1
    finally:
        device.reset()

def test_make_credential():
    pass

def test_curve_explicit_algorithm_is_preserved(device):
    result = device.doMC(key_params=[{"alg": -9, "type": "public-key"}])
    public_key = dict(result["res"].attestation_object.auth_data.credential_data.public_key)
    assert public_key[3] == -9

def test_attestation_format(MCRes):
    assert MCRes['res'].attestation_object.fmt in ["packed", "tpm", "android-key", "adroid-safetynet"]

@pytest.mark.parametrize("alg", [ES256.ALGORITHM, ES384.ALGORITHM, ES512.ALGORITHM, EdDSA.ALGORITHM])
def test_device_attestation_uses_sha256(device, info, alg):
    if {"alg": alg, "type": "public-key"} not in info.algorithms:
        pytest.skip("algorithm is not advertised by this authenticator")

    result = device.MC(rp={"id": "login.microsoft.com", "name": "Microsoft"},
                       key_params=[{"alg": alg, "type": "public-key"}])
    att = result["res"]
    assert att.fmt == "packed"
    assert att.att_stmt["alg"] == ES256.ALGORITHM
    assert len(att.att_stmt["x5c"]) == 1
    key = x509.load_der_x509_certificate(att.att_stmt["x5c"][0]).public_key()
    key.verify(att.att_stmt["sig"], att.auth_data + result["req"]["client_data_hash"], ec.ECDSA(hashes.SHA256()))

def test_authdata_length(MCRes):
    assert len(MCRes['res'].attestation_object.auth_data) >= 77

def test_missing_cdh(device):
    with pytest.raises(CtapError) as e:
        device.MC(client_data_hash=None)

    assert e.value.code == CtapError.ERR.MISSING_PARAMETER

def test_bad_type_cdh(device):
    with pytest.raises(CtapError) as e:
        device.MC(client_data_hash={"type": "wrong"})

def test_make_credential_rejects_truncated_map(device):
    response = device.send_data(CTAPHID.CBOR, b"\x01\xa0")
    assert response == bytes([CtapError.ERR.MISSING_PARAMETER])

@pytest.mark.parametrize("client_data_hash", [b"", b"\x00" * 31, b"\x00" * 33])
def test_make_credential_rejects_invalid_client_data_hash_length(device, client_data_hash):
    with pytest.raises(CtapError) as e:
        device.MC(client_data_hash=client_data_hash)

    assert e.value.code == CtapError.ERR.INVALID_LENGTH

def test_make_credential_rejects_empty_rp_id(device):
    with pytest.raises(CtapError) as e:
        device.MC(rp={"id": "", "name": "Example RP"})

    assert e.value.code == CtapError.ERR.INVALID_LENGTH

def test_make_credential_rejects_empty_user_id(device):
    with pytest.raises(CtapError) as e:
        device.MC(user={"id": b"", "name": "A. User"})

    assert e.value.code == CtapError.ERR.INVALID_PARAMETER

def test_missing_user(device):
    with pytest.raises(CtapError) as e:
        device.MC(user=None)

    assert e.value.code == CtapError.ERR.MISSING_PARAMETER

def test_bad_type_user_user(device):
    with pytest.raises(CtapError) as e:
        device.MC(user=b"12345678")

def test_missing_rp(device):
    with pytest.raises(CtapError) as e:
        device.MC(rp=None)

    assert e.value.code == CtapError.ERR.MISSING_PARAMETER

def test_bad_type_rp(device):
    with pytest.raises(CtapError) as e:
        device.MC(rp=b"12345678")

def test_missing_pubKeyCredParams(device):
    with pytest.raises(CtapError) as e:
        device.MC(key_params=None)

    assert e.value.code == CtapError.ERR.MISSING_PARAMETER

def test_bad_type_pubKeyCredParams(device):
    with pytest.raises(CtapError) as e:
        device.MC(key_params=b"12345678")

def test_bad_type_excludeList(device):
    with pytest.raises(CtapError) as e:
        device.MC(exclude_list=8)

def test_bad_type_extensions(device):
    with pytest.raises(CtapError) as e:
        device.MC(extensions=8)

def test_bad_type_options(device):
    with pytest.raises(CtapError) as e:
        device.MC(options=8)

def test_bad_type_rp_name(device):
    with pytest.raises(CtapError) as e:
        device.MC(rp={"id": "test.org", "name": 8, "icon": "icon"})

def test_bad_type_rp_id(device):
    with pytest.raises(CtapError) as e:
        device.MC(rp={"id": 8, "name": "name", "icon": "icon"})

def test_bad_type_user_name(device):
    with pytest.raises(CtapError) as e:
        device.MC(user={"id": b"user_id", "name": 8})

def test_bad_type_user_id(device):
    with pytest.raises(CtapError) as e:
        device.MC(user={"id": "user_id", "name": "name"})

def test_bad_type_user_displayName(device):
    with pytest.raises(CtapError) as e:
        device.MC(user={"id": "user_id", "name": "name", "displayName": 8})

@pytest.mark.parametrize(
    "alg", [ES256.ALGORITHM, ES384.ALGORITHM, ES512.ALGORITHM, ES256K.ALGORITHM, EdDSA.ALGORITHM]
)
def test_algorithms(device, info, alg):
    if ({'alg': alg, 'type': 'public-key'} in info.algorithms):
        device.doMC(key_params=[{"alg": alg, "type": "public-key"}])

@pytest.mark.parametrize(
    "alg, verifier",
    [
        (ES256.ALGORITHM, ES256),
        (ES384.ALGORITHM, ES384),
        (ES512.ALGORITHM, ES512),
        (EdDSA.ALGORITHM, EdDSA),
        (ES256K.ALGORITHM, ES256K),
    ],
)
def test_signing_curves_get_assertion_signature(device, info, alg, verifier):
    advertised = {'alg': alg, 'type': 'public-key'} in info.algorithms
    if not advertised and alg != ES256K.ALGORITHM:
        pytest.skip("algorithm is not advertised by this authenticator")

    try:
        mc = device.doMC(key_params=[{"alg": alg, "type": "public-key"}])
    except CtapError as e:
        if alg == ES256K.ALGORITHM and e.code == CtapError.ERR.UNSUPPORTED_ALGORITHM:
            pytest.skip("ES256K is not accepted by this firmware build")
        raise

    att_obj = mc['res'].attestation_object
    cred_id = att_obj.auth_data.credential_data.credential_id
    ga = device.doGA(allow_list=[{"id": cred_id, "type": "public-key"}])
    assertion = ga['res'].get_response(0)
    signed_data = assertion.response.authenticator_data + ga['req']['client_data'].hash
    public_key = att_obj.auth_data.credential_data.public_key

    verifier(public_key).verify(signed_data, assertion.response.signature)

def test_missing_pubKeyCredParams_type(device):
    with pytest.raises(CtapError) as e:
        device.MC(key_params=[{"alg": ES256.ALGORITHM}])

    assert e.value.code == CtapError.ERR.INVALID_CBOR

def test_missing_pubKeyCredParams_alg(device):
    with pytest.raises(CtapError) as e:
        device.MC(key_params=[{"type": "public-key"}])

    assert e.value.code in [
        CtapError.ERR.INVALID_CBOR,
        CtapError.ERR.UNSUPPORTED_ALGORITHM,
    ]

def test_bad_type_pubKeyCredParams_alg(device):
    with pytest.raises(CtapError) as e:
        device.MC(key_params=[{"alg": "7", "type": "public-key"}])

    assert e.value.code == CtapError.ERR.CBOR_UNEXPECTED_TYPE

def test_unsupported_pubKeyCredParams_type(device):
    with pytest.raises(CtapError) as e:
        device.MC(key_params=[{"alg": ES256.ALGORITHM, "type": "rot13"}])

    assert e.value.code == CtapError.ERR.UNSUPPORTED_ALGORITHM

def test_unsupported_algorithm(device):
    with pytest.raises(CtapError) as e:
        device.doMC(key_params=[{"alg": 1337, "type": "public-key"}])

    assert e.value.code == CtapError.ERR.UNSUPPORTED_ALGORITHM

def test_exclude_list(resetdevice):
    resetdevice.MC(exclude_list=[{"id": b"1234", "type": "rot13"}])

def test_exclude_list2(resetdevice):
    resetdevice.MC(exclude_list=[{"id": b"1234", "type": "mangoPapayaCoconutNotAPublicKey"}])

def test_bad_type_exclude_list(device):
    with pytest.raises(CtapError) as e:
        device.MC(exclude_list=["1234"])

def test_missing_exclude_list_type(device):
    with pytest.raises(CtapError) as e:
        device.MC(exclude_list=[{"id": b"1234"}])

def test_missing_exclude_list_id(device):
    with pytest.raises(CtapError) as e:
        device.MC(exclude_list=[{"type": "public-key"}])

def test_bad_type_exclude_list_id(device):
    with pytest.raises(CtapError) as e:
        device.MC(exclude_list=[{"type": "public-key", "id": "1234"}])

def test_bad_type_exclude_list_type(device):
    with pytest.raises(CtapError) as e:
        device.doMC(exclude_list=[{"type": b"public-key", "id": b"1234"}])

def test_exclude_list_excluded(device):
    res = device.doMC()['res'].attestation_object
    with pytest.raises(CtapError) as e:
        device.doMC(exclude_list=[
            {"id": res.auth_data.credential_data.credential_id, "type": "public-key"}
        ])

    assert e.value.code == CtapError.ERR.CREDENTIAL_EXCLUDED

def test_unknown_option(device):
    device.reset()
    device.MC(options={"unknown": False})
