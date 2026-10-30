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


import os
import struct
import pytest
from fido2.ctap import CtapError
from fido2.ctap2.base import Ctap2
from fido2.ctap2.pin import ClientPin
from fido2.webauthn import UserVerificationRequirement
from fido2.hid import CTAPHID
from fido2 import cbor
from fido2.cose import CoseKey
from fido2.utils import sha256, websafe_decode, websafe_encode
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives import hashes
from utils import *

PS_ALG_ES256 = -7
PS_ALG_ESP256 = -9
PS_ALG_ESP256_SPLIT_ARKG = -65539
ARKG_KTY = -65537
ARKG_P256_ALG = -65700
FIDO2_ALG_ECDH_ES = -25

RP_ID = "previewsign.example.com"
RP_ID_HASH = sha256(RP_ID.encode())
RP = {"id": RP_ID, "name": "previewSign Test RP"}
USER = {"id": b"ps_test_user", "name": "psuser", "displayName": "PS User"}
KEY_PARAMS = [{"type": "public-key", "alg": PS_ALG_ES256}]

es256_outer_cred_id = None
es256_inner_cred_id = None
es256_inner_pub_key = None
arkg_outer_cred_id = None
arkg_inner_cred_id = None
arkg_seed_key = None


@pytest.fixture(scope="module", autouse=True)
def require_previewsign(device):
    ctap2 = device.client()._backend.ctap2
    if "previewSign" not in ctap2.get_info().extensions:
        pytest.skip("previewSign extension is not enabled in this build")
    device.reset()


def parse_inner_auth_data(raw):
    """Parse authData bytes into a dict with rpIdHash, flags, counter,
    and optionally attested credential data and extensions."""
    result = {}
    idx = 0
    result["rp_id_hash"] = raw[idx:idx + 32]
    idx += 32
    result["flags"] = raw[idx]
    idx += 1
    result["counter"] = struct.unpack(">I", raw[idx:idx + 4])[0]
    idx += 4

    if result["flags"] & 0x40:
        result["aaguid"] = raw[idx:idx + 16]
        idx += 16
        cred_id_len = struct.unpack(">H", raw[idx:idx + 2])[0]
        idx += 2
        result["credential_id"] = raw[idx:idx + cred_id_len]
        idx += cred_id_len
        cose_data, remaining = cbor.decode_from(raw[idx:])
        result["cose_key"] = cose_data
        idx += len(raw[idx:]) - len(remaining)

    if result["flags"] & 0x80:
        ext_data, remaining = cbor.decode_from(raw[idx:])
        result["extensions"] = ext_data
        idx += len(raw[idx:]) - len(remaining)

    return result


def extract_inner_attestation(att_resp):
    """Extract inner attestation object from MC unsigned extension outputs.
    Returns (inner_cred_id, parsed_inner_auth, att_obj_bytes, inner_att_dict)."""
    unsigned_ext = att_resp.unsigned_extension_outputs
    if not unsigned_ext:
        try:
            unsigned_ext = att_resp[6]
        except (KeyError, IndexError, TypeError):
            pass
    if not unsigned_ext:
        return None, None, None, None

    ps_unsigned = unsigned_ext.get("previewSign", {}) if isinstance(unsigned_ext, dict) else {}
    att_obj_bytes = ps_unsigned.get(7)
    if not att_obj_bytes:
        return None, None, None, None

    inner_att = cbor.decode(att_obj_bytes)
    inner_auth_bytes = inner_att.get(2)
    if not inner_auth_bytes:
        return None, None, att_obj_bytes, inner_att

    parsed = parse_inner_auth_data(inner_auth_bytes)
    return parsed.get("credential_id"), parsed, att_obj_bytes, inner_att


def ec_pubkey_from_cose(cose):
    """Convert a COSE ES256/ESP256 key dict to a cryptography EC public key."""
    x = cose.get(-2) if isinstance(cose, dict) else cose[-2]
    y = cose.get(-3) if isinstance(cose, dict) else cose[-3]
    point = b"\x04" + x + y
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)


def test_previewsign_info(device):
    ctap2 = device.client()._backend.ctap2
    info = ctap2.get_info()
    assert "previewSign" in info.extensions


def test_previewsign_es256_make_credential(device):
    global es256_outer_cred_id, es256_inner_cred_id, es256_inner_pub_key
    att_resp = device.MC(
        rp=RP,
        user={"id": os.urandom(16), "name": "es256user", "displayName": "ES256 User"},
        key_params=KEY_PARAMS,
        extensions={"previewSign": {3: [PS_ALG_ES256], 4: 1}},
    )["res"]

    auth = att_resp.auth_data
    es256_outer_cred_id = auth.credential_data.credential_id
    assert es256_outer_cred_id is not None

    # Outer authData.extensions["previewSign"] MUST contain ONLY {3: chosenAlg}
    ext = auth.extensions
    assert ext is not None
    ps_val = ext.get("previewSign")
    assert ps_val == {3: PS_ALG_ES256}

    es256_inner_cred_id, parsed, _, inner_att = extract_inner_attestation(att_resp)
    assert es256_inner_cred_id is not None
    assert es256_inner_cred_id != es256_outer_cred_id
    assert inner_att.get(1) == "none"
    assert inner_att.get(3) == {}
    assert parsed["extensions"] == {"previewSign": {4: 1}}

    es256_inner_pub_key = parsed.get("cose_key")
    assert es256_inner_pub_key is not None
    assert es256_inner_pub_key.get(1) == 2
    assert es256_inner_pub_key.get(3) == PS_ALG_ES256
    assert es256_inner_pub_key.get(-1) == 1


def test_previewsign_es256_sign(device):
    assert es256_outer_cred_id is not None
    assert es256_inner_cred_id is not None
    assert es256_inner_pub_key is not None

    payload = os.urandom(100)
    ga_resp = device.GA(
        rp_id=RP_ID,
        allow_list=[{"type": "public-key", "id": es256_outer_cred_id}],
        extensions={"previewSign": {2: es256_inner_cred_id, 6: payload}},
    )["res"]
    ga_ext = ga_resp.auth_data.extensions
    assert ga_ext is not None
    ps_out = ga_ext.get("previewSign")
    assert isinstance(ps_out, dict)
    assert list(ps_out.keys()) == [6]
    sig = ps_out.get(6)
    assert sig is not None and len(sig) > 0

    pub = ec_pubkey_from_cose(es256_inner_pub_key)
    pub.verify(sig, payload, ec.ECDSA(hashes.SHA256()))


@pytest.mark.parametrize("size", [0, 1, 64, 200])
def test_previewsign_es256_sign_various_sizes(device, size):
    assert es256_outer_cred_id is not None
    assert es256_inner_cred_id is not None
    assert es256_inner_pub_key is not None

    payload = os.urandom(size)
    ga_resp = device.GA(
        rp_id=RP_ID,
        allow_list=[{"type": "public-key", "id": es256_outer_cred_id}],
        extensions={"previewSign": {2: es256_inner_cred_id, 6: payload}},
    )["res"]
    sig = ga_resp.auth_data.extensions.get("previewSign", {}).get(6)
    assert sig is not None

    pub = ec_pubkey_from_cose(es256_inner_pub_key)
    pub.verify(sig, payload, ec.ECDSA(hashes.SHA256()))


def test_previewsign_arkg_make_credential(device):
    global arkg_outer_cred_id, arkg_inner_cred_id, arkg_seed_key
    att_resp = device.MC(
        rp=RP,
        user={"id": os.urandom(16), "name": "arkguser", "displayName": "ARKG User"},
        key_params=KEY_PARAMS,
        extensions={"previewSign": {3: [PS_ALG_ESP256_SPLIT_ARKG], 4: 1}},
    )["res"]

    auth = att_resp.auth_data
    arkg_outer_cred_id = auth.credential_data.credential_id
    outer_aaguid = auth.credential_data.aaguid

    ext = auth.extensions
    assert ext is not None
    ps_signed = ext.get("previewSign")
    assert ps_signed == {3: PS_ALG_ESP256_SPLIT_ARKG}

    arkg_inner_cred_id, parsed, att_obj_bytes, inner_att = extract_inner_attestation(att_resp)
    assert att_obj_bytes is not None
    assert arkg_inner_cred_id is not None
    assert arkg_inner_cred_id != arkg_outer_cred_id
    assert inner_att.get(1) == "none"
    assert inner_att.get(3) == {}

    assert parsed["rp_id_hash"] == RP_ID_HASH
    assert parsed["flags"] == auth.flags
    assert parsed["counter"] == 0

    inner_aaguid = parsed.get("aaguid")
    assert inner_aaguid == outer_aaguid

    inner_ext = parsed.get("extensions")
    assert inner_ext == {"previewSign": {4: 1}}


def test_previewsign_arkg_cose_key_structure(device):
    att_resp = device.MC(
        rp=RP,
        user={"id": os.urandom(16), "name": "arkgkey", "displayName": "ARKG Key"},
        key_params=KEY_PARAMS,
        extensions={"previewSign": {3: [PS_ALG_ESP256_SPLIT_ARKG], 4: 1}},
    )["res"]
    _, parsed, _, _ = extract_inner_attestation(att_resp)
    assert parsed is not None

    cose_key_data = parsed.get("cose_key")
    assert cose_key_data is not None

    seed_key = CoseKey.parse(cose_key_data)
    assert seed_key.get(1) == ARKG_KTY
    assert seed_key.get(3) == ARKG_P256_ALG

    pk_bl = seed_key.get(-1)
    assert isinstance(pk_bl, dict)
    assert pk_bl.get(1) == 2
    assert pk_bl.get(3) == PS_ALG_ES256
    assert pk_bl.get(-1) == 1

    pk_kem = seed_key.get(-2)
    assert isinstance(pk_kem, dict)
    assert pk_kem.get(1) == 2
    assert pk_kem.get(3) == FIDO2_ALG_ECDH_ES
    assert pk_kem.get(-1) == 1

    assert seed_key.get(-3) == PS_ALG_ESP256


@pytest.mark.parametrize("rk", [False, True])
def test_previewsign_arkg_sign_verify(device, rk):
    global arkg_seed_key
    att_resp = device.MC(
        rp=RP,
        user={"id": os.urandom(16), "name": "arkgsign", "displayName": "ARKG Sign"},
        key_params=KEY_PARAMS,
        options={"rk": rk},
        extensions={"previewSign": {3: [PS_ALG_ESP256_SPLIT_ARKG], 4: 1}},
    )["res"]

    outer_cred_id = att_resp.auth_data.credential_data.credential_id
    inner_cred_id, parsed, _, _ = extract_inner_attestation(att_resp)
    assert inner_cred_id is not None

    cose_key_data = parsed.get("cose_key")
    arkg_seed_key = CoseKey.parse(cose_key_data)

    for ctx in [b"test-arkg-ctx", b"", b"C" * 64]:
        ikm = os.urandom(32)
        pk_derived, additional_args = arkg_seed_key.derive_public_key(ikm, ctx)

        kh = additional_args.get(-1)
        assert kh is not None and len(kh) == 81

        tbs = sha256(b"ARKG test payload " + ctx)
        additional_args_cbor = cbor.encode(additional_args)

        ga_resp = device.GA(
            rp_id=RP_ID,
            allow_list=[{"type": "public-key", "id": outer_cred_id}],
            extensions={"previewSign": {2: inner_cred_id, 6: tbs, 7: additional_args_cbor}},
        )["res"]

        ga_ext = ga_resp.auth_data.extensions
        assert ga_ext is not None
        arkg_sig = ga_ext.get("previewSign", {}).get(6)
        assert arkg_sig is not None and len(arkg_sig) > 0

        pk_ec = ec_pubkey_from_cose(pk_derived)
        pk_ec.verify(arkg_sig, tbs, ec.ECDSA(utils.Prehashed(hashes.SHA256())))


def test_previewsign_fido2client_arkg_webauthn_flow(device):
    """End-to-end WebAuthn client ceremony via python-fido2 PreviewSignExtension."""
    reg = device.doMC(
        rk=False,
        extensions={
            "previewSign": {
                "generateKey": {
                    "algorithms": [-999, PS_ALG_ESP256_SPLIT_ARKG],
                }
            }
        },
    )
    outer_cred_id = reg["res"].attestation_object.auth_data.credential_data.credential_id
    gen_key = reg["client_extension_results"]["previewSign"]["generatedKey"]
    assert gen_key["algorithm"] == PS_ALG_ESP256_SPLIT_ARKG

    seed = CoseKey.parse(cbor.decode(websafe_decode(gen_key["publicKey"])))
    pk_derived, args = seed.derive_public_key(os.urandom(32), b"webauthn-flow")
    tbs = sha256(b"WebAuthn client previewSign ARKG document")

    auth = device.doGA(
        allow_list=[{"type": "public-key", "id": outer_cred_id}],
        extensions={
            "previewSign": {
                "signByCredential": {
                    websafe_encode(outer_cred_id): {
                        "keyHandle": gen_key["keyHandle"],
                        "tbs": tbs,
                        "additionalArgs": cbor.encode(args),
                    }
                }
            }
        },
    )["res"].get_response(0)

    raw_sig = websafe_decode(auth.client_extension_results["previewSign"]["signature"])
    ec_pubkey_from_cose(pk_derived).verify(
        raw_sig, tbs, ec.ECDSA(utils.Prehashed(hashes.SHA256()))
    )


def test_previewsign_unsupported_algorithm(device):
    with pytest.raises(CtapError) as e:
        device.MC(
            rp=RP,
            user={"id": os.urandom(16), "name": "erruser", "displayName": "Err"},
            key_params=KEY_PARAMS,
            extensions={"previewSign": {3: [-999], 4: 1}},
        )
    assert e.value.code == CtapError.ERR.UNSUPPORTED_ALGORITHM


@pytest.mark.parametrize("bad_flags", [2, 3, 4, 6, 7])
def test_previewsign_invalid_flags(device, bad_flags):
    with pytest.raises(CtapError) as e:
        device.MC(
            rp=RP,
            user={"id": os.urandom(16), "name": "erruser", "displayName": "Err"},
            key_params=KEY_PARAMS,
            extensions={"previewSign": {3: [PS_ALG_ES256], 4: bad_flags}},
        )
    assert e.value.code == CtapError.ERR.INVALID_OPTION


@pytest.mark.parametrize(
    "bad_ga_ext",
    [
        {6: b"test-tbs"},  # missing keyHandle (key 2)
        {2: b"\x00" * 32},  # missing tbs (key 6)
        {},  # empty map
    ],
)
def test_previewsign_missing_required_ga_fields(device, bad_ga_ext):
    assert es256_outer_cred_id is not None
    if 2 in bad_ga_ext:
        bad_ga_ext = {2: es256_inner_cred_id}
    with pytest.raises(CtapError) as e:
        device.GA(
            rp_id=RP_ID,
            allow_list=[{"type": "public-key", "id": es256_outer_cred_id}],
            extensions={"previewSign": bad_ga_ext},
        )
    assert e.value.code == CtapError.ERR.INVALID_OPTION


def test_previewsign_empty_allow_list_rejected(device):
    assert es256_inner_cred_id is not None
    with pytest.raises(CtapError) as e:
        device.GA(
            rp_id=RP_ID,
            allow_list=None,
            extensions={"previewSign": {2: es256_inner_cred_id, 6: b"no-allow-list"}},
        )
    assert e.value.code == CtapError.ERR.INVALID_OPTION


def test_previewsign_tampered_or_mismatched_key_handle_rejected(device):
    """Key 2 (signing keyHandle) must verify against the credential's HMAC handle."""
    att_a = device.MC(
        rp=RP,
        user={"id": os.urandom(16), "name": "kha", "displayName": "KH A"},
        key_params=KEY_PARAMS,
        extensions={"previewSign": {3: [PS_ALG_ES256], 4: 0}},
    )["res"]
    outer_a = att_a.auth_data.credential_data.credential_id
    inner_a, _, _, _ = extract_inner_attestation(att_a)

    att_b = device.MC(
        rp=RP,
        user={"id": os.urandom(16), "name": "khb", "displayName": "KH B"},
        key_params=KEY_PARAMS,
        extensions={"previewSign": {3: [PS_ALG_ES256], 4: 0}},
    )["res"]
    outer_b = att_b.auth_data.credential_data.credential_id
    inner_b, _, _, _ = extract_inner_attestation(att_b)

    tampered = bytearray(inner_a)
    tampered[-1] ^= 0x01

    for bad_kh in [bytes(tampered), b"", inner_b]:
        with pytest.raises(CtapError) as e:
            device.GA(
                rp_id=RP_ID,
                allow_list=[{"type": "public-key", "id": outer_a}],
                options={"up": False},
                extensions={"previewSign": {2: bad_kh, 6: b"tampered"}},
            )
        assert e.value.code == CtapError.ERR.INVALID_CREDENTIAL

    # Multi-credential allowList selects the credential matching keyHandle
    ga_multi = device.GA(
        rp_id=RP_ID,
        allow_list=[
            {"type": "public-key", "id": outer_b},
            {"type": "public-key", "id": outer_a},
        ],
        options={"up": False},
        extensions={"previewSign": {2: inner_a, 6: b"multi-allowlist"}},
    )["res"]
    assert ga_multi.credential["id"] == outer_a


def test_previewsign_rejected_on_non_previewsign_credential(device):
    """A standard credential registered without previewSign must never sign raw tbs."""
    normal_mc = device.MC(
        rp=RP,
        user={"id": os.urandom(16), "name": "plainuser", "displayName": "Plain"},
        key_params=KEY_PARAMS,
    )["res"]
    normal_cred_id = normal_mc.auth_data.credential_data.credential_id

    with pytest.raises(CtapError) as e:
        device.GA(
            rp_id=RP_ID,
            allow_list=[{"type": "public-key", "id": normal_cred_id}],
            extensions={"previewSign": {2: b"\x00" * 32, 6: b"unauthorized-raw-sign"}},
        )
    assert e.value.code == CtapError.ERR.INVALID_CREDENTIAL


def test_previewsign_up_and_uv_flag_enforcement(device):
    """Verify unattended (0), require-up (1), and require-uv (5) policy enforcement."""
    # flags=0 (unattended) signs with up=False
    mc0 = device.MC(
        rp=RP,
        user={"id": os.urandom(16), "name": "f0", "displayName": "F0"},
        key_params=KEY_PARAMS,
        extensions={"previewSign": {3: [PS_ALG_ES256], 4: 0}},
    )["res"]
    outer0 = mc0.auth_data.credential_data.credential_id
    inner0, parsed0, _, _ = extract_inner_attestation(mc0)
    ga0 = device.GA(
        rp_id=RP_ID,
        allow_list=[{"type": "public-key", "id": outer0}],
        options={"up": False},
        extensions={"previewSign": {2: inner0, 6: b"unattended-msg"}},
    )["res"]
    assert not (ga0.auth_data.flags & 0x01)
    ec_pubkey_from_cose(parsed0["cose_key"]).verify(
        ga0.auth_data.extensions["previewSign"][6],
        b"unattended-msg",
        ec.ECDSA(hashes.SHA256()),
    )

    # flags=1 (require-up) rejects up=False with UP_REQUIRED
    mc1 = device.MC(
        rp=RP,
        user={"id": os.urandom(16), "name": "f1", "displayName": "F1"},
        key_params=KEY_PARAMS,
        extensions={"previewSign": {3: [PS_ALG_ES256], 4: 1}},
    )["res"]
    outer1 = mc1.auth_data.credential_data.credential_id
    inner1, _, _, _ = extract_inner_attestation(mc1)
    with pytest.raises(CtapError) as e:
        device.GA(
            rp_id=RP_ID,
            allow_list=[{"type": "public-key", "id": outer1}],
            options={"up": False},
            extensions={"previewSign": {2: inner1, 6: b"needs-up"}},
        )
    assert e.value.code == CtapError.ERR.UP_REQUIRED

    # flags=5 (require-uv) checks UV before UP -> PUAT_REQUIRED on both up=False and up=True
    mc5 = device.MC(
        rp=RP,
        user={"id": os.urandom(16), "name": "f5", "displayName": "F5"},
        key_params=KEY_PARAMS,
        extensions={"previewSign": {3: [PS_ALG_ES256], 4: 5}},
    )["res"]
    outer5 = mc5.auth_data.credential_data.credential_id
    inner5, _, _, _ = extract_inner_attestation(mc5)
    for up_opt in [False, True]:
        with pytest.raises(CtapError) as e:
            device.GA(
                rp_id=RP_ID,
                allow_list=[{"type": "public-key", "id": outer5}],
                options={"up": up_opt},
                extensions={"previewSign": {2: inner5, 6: b"needs-uv"}},
            )
        assert e.value.code == CtapError.ERR.PUAT_REQUIRED


def test_previewsign_arkg_missing_additional_args(device):
    assert arkg_outer_cred_id is not None
    assert arkg_inner_cred_id is not None
    with pytest.raises(CtapError) as e:
        device.GA(
            rp_id=RP_ID,
            allow_list=[{"type": "public-key", "id": arkg_outer_cred_id}],
            extensions={"previewSign": {2: arkg_inner_cred_id, 6: sha256(b"test")}},
        )
    assert e.value.code == CtapError.ERR.MISSING_PARAMETER


def test_previewsign_arkg_wrong_alg(device):
    assert arkg_outer_cred_id is not None
    assert arkg_inner_cred_id is not None
    assert arkg_seed_key is not None

    ikm = os.urandom(32)
    ctx = b"wrong-alg-ctx"
    _pk, additional_args = arkg_seed_key.derive_public_key(ikm, ctx)
    bad_args = dict(additional_args)
    bad_args[3] = -7
    bad_args_cbor = cbor.encode(bad_args)

    with pytest.raises(CtapError) as e:
        device.GA(
            rp_id=RP_ID,
            allow_list=[{"type": "public-key", "id": arkg_outer_cred_id}],
            extensions={"previewSign": {2: arkg_inner_cred_id, 6: sha256(b"test"), 7: bad_args_cbor}},
        )
    assert e.value.code == CtapError.ERR.INVALID_CREDENTIAL


def test_previewsign_arkg_corrupt_key_handle(device):
    """Corrupt key handle must return CTAP error (HMAC integrity check)."""
    att_resp = device.MC(
        rp=RP,
        user={"id": os.urandom(16), "name": "corruptuser", "displayName": "Corrupt"},
        key_params=KEY_PARAMS,
        extensions={"previewSign": {3: [PS_ALG_ESP256_SPLIT_ARKG], 4: 0}},
    )["res"]
    outer_cred_id = att_resp.auth_data.credential_data.credential_id
    inner_cred_id, parsed, _, _ = extract_inner_attestation(att_resp)
    seed_key = CoseKey.parse(parsed.get("cose_key"))

    ikm = os.urandom(32)
    ctx = b"corrupt-kh-ctx"
    _pk_derived, additional_args = seed_key.derive_public_key(ikm, ctx)
    kh = bytearray(additional_args[-1])
    for i in range(16):
        kh[i] ^= 0xFF
    corrupted_args = dict(additional_args)
    corrupted_args[-1] = bytes(kh)
    tbs = sha256(b"corrupt-test")

    with pytest.raises(CtapError) as e:
        device.GA(
            rp_id=RP_ID,
            allow_list=[{"type": "public-key", "id": outer_cred_id}],
            options={"up": False},
            extensions={"previewSign": {2: inner_cred_id, 6: tbs, 7: cbor.encode(corrupted_args)}},
        )
    assert e.value.code == CtapError.ERR.INVALID_CREDENTIAL

    # Empty tbs (0B) -> INVALID_OPTION; >64B tbs -> INVALID_LENGTH; >64B ctx -> INVALID_CREDENTIAL
    with pytest.raises(CtapError) as e:
        device.GA(
            rp_id=RP_ID,
            allow_list=[{"type": "public-key", "id": outer_cred_id}],
            options={"up": False},
            extensions={"previewSign": {2: inner_cred_id, 6: b"", 7: cbor.encode(additional_args)}},
        )
    assert e.value.code == CtapError.ERR.INVALID_OPTION

    with pytest.raises(CtapError) as e:
        device.GA(
            rp_id=RP_ID,
            allow_list=[{"type": "public-key", "id": outer_cred_id}],
            options={"up": False},
            extensions={"previewSign": {2: inner_cred_id, 6: b"\x11" * 65, 7: cbor.encode(additional_args)}},
        )
    assert e.value.code == CtapError.ERR.INVALID_LENGTH

    overlong_ctx_args = dict(additional_args)
    overlong_ctx_args[-2] = b"X" * 65
    with pytest.raises(CtapError) as e:
        device.GA(
            rp_id=RP_ID,
            allow_list=[{"type": "public-key", "id": outer_cred_id}],
            options={"up": False},
            extensions={"previewSign": {2: inner_cred_id, 6: tbs, 7: cbor.encode(overlong_ctx_args)}},
        )
    assert e.value.code == CtapError.ERR.INVALID_CREDENTIAL


@pytest.mark.parametrize("valid_flags", [0, 1, 5])
def test_previewsign_valid_flags(device, valid_flags):
    att_resp = device.MC(
        rp=RP,
        user={"id": os.urandom(16), "name": "flaguser", "displayName": "Flags"},
        key_params=KEY_PARAMS,
        extensions={"previewSign": {3: [PS_ALG_ES256], 4: valid_flags}},
    )["res"]
    assert att_resp.auth_data.credential_data is not None
    assert att_resp.auth_data.extensions["previewSign"] == {3: PS_ALG_ES256}
    _, parsed, _, _ = extract_inner_attestation(att_resp)
    assert parsed["extensions"] == {"previewSign": {4: valid_flags}}


def test_previewsign_different_credentials_different_inner_ids(device):
    inner_ids = []
    for i in range(2):
        att_resp = device.MC(
            rp=RP,
            user={"id": os.urandom(16), "name": f"detuser{i}", "displayName": f"Det {i}"},
            key_params=KEY_PARAMS,
            extensions={"previewSign": {3: [PS_ALG_ES256], 4: 1}},
        )["res"]
        inner_cred_id, _, _, _ = extract_inner_attestation(att_resp)
        assert inner_cred_id is not None
        inner_ids.append(inner_cred_id)
    assert inner_ids[0] != inner_ids[1]


def test_previewsign_standard_sig_valid_alongside(device):
    att_resp = device.MC(
        rp=RP,
        user={"id": os.urandom(16), "name": "dualuser", "displayName": "Dual"},
        key_params=KEY_PARAMS,
        extensions={"previewSign": {3: [PS_ALG_ES256], 4: 1}},
    )["res"]
    outer_cred_id = att_resp.auth_data.credential_data.credential_id
    outer_pub_key = att_resp.auth_data.credential_data.public_key
    inner_cred_id, _, _, _ = extract_inner_attestation(att_resp)
    assert inner_cred_id is not None

    cdh = sha256(os.urandom(32))
    ga_resp = device.GA(
        rp_id=RP_ID,
        client_data_hash=cdh,
        allow_list=[{"type": "public-key", "id": outer_cred_id}],
        extensions={"previewSign": {2: inner_cred_id, 6: b"test-payload"}},
    )["res"]
    std_sig = ga_resp.signature
    assert std_sig is not None and len(std_sig) > 0

    signed_data = bytes(ga_resp.auth_data) + cdh
    outer_pub = ec_pubkey_from_cose(outer_pub_key)
    outer_pub.verify(std_sig, signed_data, ec.ECDSA(hashes.SHA256()))


def test_previewsign_flags_default_up(device):
    """When key 4 (flags) is omitted, default should be UP (1) in inner att-obj."""
    att_resp = device.MC(
        rp=RP,
        user={"id": os.urandom(16), "name": "defaultup", "displayName": "Default UP"},
        key_params=KEY_PARAMS,
        extensions={"previewSign": {3: [PS_ALG_ES256]}},
    )["res"]

    ext = att_resp.auth_data.extensions
    assert ext is not None
    assert ext.get("previewSign") == {3: PS_ALG_ES256}
    inner_id, parsed, _, _ = extract_inner_attestation(att_resp)
    assert parsed["extensions"] == {"previewSign": {4: 1}}

    # Verify UP is actually enforced on the credential when flags was omitted
    with pytest.raises(CtapError) as e:
        device.GA(
            rp_id=RP_ID,
            allow_list=[{"type": "public-key", "id": att_resp.auth_data.credential_data.credential_id}],
            options={"up": False},
            extensions={"previewSign": {2: inner_id, 6: b"default-up-enforced"}},
        )
    assert e.value.code == CtapError.ERR.UP_REQUIRED


def test_previewsign_flags_explicit_zero(device):
    """When key 4 is explicitly set to 0, inner att-obj records 0."""
    att_resp = device.MC(
        rp=RP,
        user={"id": os.urandom(16), "name": "zerof", "displayName": "Zero Flags"},
        key_params=KEY_PARAMS,
        extensions={"previewSign": {3: [PS_ALG_ES256], 4: 0}},
    )["res"]

    assert att_resp.auth_data.extensions.get("previewSign") == {3: PS_ALG_ES256}
    _, parsed, _, _ = extract_inner_attestation(att_resp)
    assert parsed["extensions"] == {"previewSign": {4: 0}}


def test_previewsign_arkg_invalid_params_returns_error(device):
    """ARKG with missing key handle or malformed CBOR in additional_args returns CTAP error."""
    att_resp = device.MC(
        rp=RP,
        user={"id": os.urandom(16), "name": "badarkguser", "displayName": "Bad ARKG"},
        key_params=KEY_PARAMS,
        extensions={"previewSign": {3: [PS_ALG_ESP256_SPLIT_ARKG], 4: 0}},
    )["res"]
    outer_cred_id = att_resp.auth_data.credential_data.credential_id
    inner_cred_id, _, _, _ = extract_inner_attestation(att_resp)

    tbs = sha256(b"bad-arkg-test")
    for bad_args, expected_err in [
        (cbor.encode({3: PS_ALG_ESP256_SPLIT_ARKG}), CtapError.ERR.INVALID_CREDENTIAL),
        (b"", CtapError.ERR.INVALID_CBOR),
        (b"\xff\xfe", CtapError.ERR.INVALID_CBOR),
        (cbor.encode([1, 2]), CtapError.ERR.CBOR_UNEXPECTED_TYPE),
    ]:
        with pytest.raises(CtapError) as e:
            device.GA(
                rp_id=RP_ID,
                allow_list=[{"type": "public-key", "id": outer_cred_id}],
                options={"up": False},
                extensions={"previewSign": {2: inner_cred_id, 6: tbs, 7: bad_args}},
            )
        assert e.value.code == expected_err


def test_previewsign_cbor_types_duplicates_and_canonical_order(device):
    """Verify strict CBOR type checks, duplicate key rejection, and canonical extension ordering."""
    # Type & ceremony errors on MakeCredential (matching YubiKey 5.8)
    for bad_mc_ext, expected in [
        (True, CtapError.ERR.CBOR_UNEXPECTED_TYPE),
        ({3: PS_ALG_ES256}, CtapError.ERR.CBOR_UNEXPECTED_TYPE),
        ({3: ["not-int"]}, CtapError.ERR.CBOR_UNEXPECTED_TYPE),
        ({3: [PS_ALG_ES256], 4: -1}, CtapError.ERR.CBOR_UNEXPECTED_TYPE),
        ({3: [PS_ALG_ES256], 4: "1"}, CtapError.ERR.CBOR_UNEXPECTED_TYPE),
        ({2: b"kh", 6: b"tbs"}, CtapError.ERR.INVALID_PARAMETER),
        ({3: [PS_ALG_ES256], 99: 1}, CtapError.ERR.CBOR_UNEXPECTED_TYPE),
    ]:
        with pytest.raises(CtapError) as e:
            device.MC(
                rp=RP,
                user={"id": os.urandom(16), "name": "typeerr", "displayName": "Type Err"},
                key_params=KEY_PARAMS,
                extensions={"previewSign": bad_mc_ext},
            )
        assert e.value.code == expected

    # Canonical CBOR ordering when combined with other extensions ("credBlob" < "credProtect" < "previewSign" < "thirdPartyPayment")
    mc_combo = device.MC(
        rp=RP,
        user={"id": os.urandom(16), "name": "combo", "displayName": "Combo"},
        key_params=KEY_PARAMS,
        options={"rk": True},
        extensions={
            "credBlob": b"blob",
            "credProtect": 1,
            "previewSign": {3: [PS_ALG_ESP256_SPLIT_ARKG], 4: 0},
            "thirdPartyPayment": True,
        },
    )["res"]
    outer_id = mc_combo.auth_data.credential_data.credential_id
    inner_id, parsed, _, _ = extract_inner_attestation(mc_combo)
    seed = CoseKey.parse(parsed["cose_key"])
    _, valid_args = seed.derive_public_key(os.urandom(32), b"dup-check")
    tbs = sha256(b"dup-check")

    # Verify cbor.decode (which enforces canonical map keys in python-fido2 when strict) parses extensions cleanly
    assert list(mc_combo.auth_data.extensions.keys()) == [
        "credBlob",
        "credProtect",
        "previewSign",
        "thirdPartyPayment",
    ]

    ga_combo = device.GA(
        rp_id=RP_ID,
        allow_list=[{"type": "public-key", "id": outer_id}],
        options={"up": False},
        extensions={
            "credBlob": True,
            "previewSign": {2: inner_id, 6: tbs, 7: cbor.encode(valid_args)},
            "thirdPartyPayment": True,
        },
    )["res"]
    assert list(ga_combo.auth_data.extensions.keys()) == [
        "credBlob",
        "previewSign",
        "thirdPartyPayment",
    ]

    # Duplicate keys in additional_args (-1, -2, and 3) rejected with INVALID_CBOR
    dup_alg3 = (
        bytes.fromhex("a4033a00010002033a00010002")
        + bytes([0x20]) + cbor.encode(valid_args[-1])
        + bytes([0x21]) + cbor.encode(valid_args[-2])
    )
    dup_kh = (
        bytes.fromhex("a4033a00010002")
        + bytes([0x20]) + cbor.encode(valid_args[-1])
        + bytes([0x20]) + cbor.encode(valid_args[-1])
        + bytes([0x21]) + cbor.encode(valid_args[-2])
    )
    dup_ctx = (
        bytes.fromhex("a4033a00010002")
        + bytes([0x20]) + cbor.encode(valid_args[-1])
        + bytes([0x21]) + cbor.encode(valid_args[-2])
        + bytes([0x21]) + cbor.encode(valid_args[-2])
    )
    for dup_args in [dup_alg3, dup_kh, dup_ctx]:
        with pytest.raises(CtapError) as e:
            device.GA(
                rp_id=RP_ID,
                allow_list=[{"type": "public-key", "id": outer_id}],
                options={"up": False},
                extensions={"previewSign": {2: inner_id, 6: tbs, 7: dup_args}},
            )
        assert e.value.code == CtapError.ERR.INVALID_CBOR

    # Raw CBOR duplicate key 2 in outer GetAssertion previewSign map rejected with INVALID_CBOR
    ctap2 = device.client()._backend.ctap2
    part123 = cbor.encode({
        1: RP_ID,
        2: sha256(b"raw-dup"),
        3: [{"type": "public-key", "id": outer_id}],
    })
    part5 = cbor.encode({5: {"up": False}})
    dup_outer_ps = (
        bytes([0xa4, 0x02]) + cbor.encode(inner_id)
        + bytes([0x02]) + cbor.encode(inner_id)
        + bytes([0x06]) + cbor.encode(tbs)
        + bytes([0x07]) + cbor.encode(cbor.encode(valid_args))
    )
    payload = bytes([0x02, 0xa5]) + part123[1:] + bytes([0x04, 0xa1]) + cbor.encode("previewSign") + dup_outer_ps + part5[1:]
    raw_resp = ctap2.device.call(CTAPHID.CBOR, payload)
    assert raw_resp[0] == CtapError.ERR.INVALID_CBOR


def test_previewsign_uv_required_with_pin(device):
    """Verify flags=5 (require-uv) succeeds with PIN/UV and preserves UV in inner authData."""
    ctap2 = device.client()._backend.ctap2
    ClientPin(ctap2).set_pin("12345678")
    try:
        reg = device.doMC(
            rk=False,
            user_verification=UserVerificationRequirement.REQUIRED,
            extensions={
                "previewSign": {
                    "generateKey": {
                        "algorithms": [PS_ALG_ESP256_SPLIT_ARKG],
                    }
                }
            },
        )
        outer_att = reg["res"].attestation_object
        outer_id = outer_att.auth_data.credential_data.credential_id
        assert outer_att.auth_data.flags & 0x04  # UV bit set on outer authData

        gen_key = reg["client_extension_results"]["previewSign"]["generatedKey"]
        inner_att_obj = cbor.decode(websafe_decode(gen_key["attestationObject"]))
        inner_parsed = parse_inner_auth_data(inner_att_obj["authData"])
        assert inner_parsed["flags"] == outer_att.auth_data.flags
        assert inner_parsed["extensions"] == {"previewSign": {4: 5}}

        seed = CoseKey.parse(cbor.decode(websafe_decode(gen_key["publicKey"])))
        pk_derived, args = seed.derive_public_key(os.urandom(32), b"uv-pin-flow")
        tbs = sha256(b"PIN UV protected previewSign payload")

        # Without UV (up=False, no PIN token), flags=5 must reject with PUAT_REQUIRED
        with pytest.raises(CtapError) as e:
            device.GA(
                rp_id="example.com",
                allow_list=[{"type": "public-key", "id": outer_id}],
                options={"up": False},
                extensions={
                    "previewSign": {
                        2: websafe_decode(gen_key["keyHandle"]),
                        6: tbs,
                        7: cbor.encode(args),
                    }
                },
            )
        assert e.value.code == CtapError.ERR.PUAT_REQUIRED

        # With UV=REQUIRED via Fido2Client (supplies PIN token), signing succeeds
        auth = device.doGA(
            allow_list=[{"type": "public-key", "id": outer_id}],
            user_verification=UserVerificationRequirement.REQUIRED,
            extensions={
                "previewSign": {
                    "signByCredential": {
                        websafe_encode(outer_id): {
                            "keyHandle": gen_key["keyHandle"],
                            "tbs": tbs,
                            "additionalArgs": cbor.encode(args),
                        }
                    }
                }
            },
        )["res"].get_response(0)

        assert auth.response.authenticator_data.flags & 0x04
        raw_sig = websafe_decode(auth.client_extension_results["previewSign"]["signature"])
        ec_pubkey_from_cose(pk_derived).verify(
            raw_sig, tbs, ec.ECDSA(utils.Prehashed(hashes.SHA256()))
        )
    finally:
        device.reset()

