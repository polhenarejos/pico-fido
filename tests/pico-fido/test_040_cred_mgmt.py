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
import pytest
import time
import random
from fido2.ctap import CtapError
from fido2.ctap2 import CredentialManagement
from fido2 import cbor
from fido2.utils import sha256
from fido2.ctap2.pin import PinProtocolV2, ClientPin
from binascii import hexlify
from utils import generate_random_user

PIN = "12345678"

@pytest.fixture(params=[PIN], scope = 'function')
def client_pin_set(request, device, client_pin):
    #device.reboot()
    device.reset()
    pin = request.param
    client_pin.set_pin(pin)

@pytest.fixture(scope = 'function')
def MC_RK_Res(device, client_pin_set):
    rp = {"id": "ssh:", "name": "Bate Goiko"}
    device.doMC(rp=rp, rk=True)

    rp = {"id": "xakcop.com", "name": "John Doe"}
    device.doMC(rp=rp, rk=True)

def PinToken(device):
    return ClientPin(device.client()._backend.ctap2).get_pin_token(PIN, permissions=ClientPin.PERMISSION.MAKE_CREDENTIAL | ClientPin.PERMISSION.CREDENTIAL_MGMT)

def CredMgmt(device):
    pt = PinToken(device)
    pin_protocol = PinProtocolV2()
    return CredentialManagement(device.client()._backend.ctap2, pin_protocol, pt)


def _test_enumeration(device, rp_map):
    "Enumerate credentials using BFS"
    credMgmt = CredMgmt(device)
    res = credMgmt.enumerate_rps()
    assert len(rp_map.keys()) == len(res)

    for rp in res:
        creds = credMgmt.enumerate_creds(sha256(rp[3]["id"].encode()))
        assert len(creds) == rp_map[rp[3]["id"]]


def _test_enumeration_interleaved(device, rp_map):
    "Enumerate credentials using DFS"
    credMgmt = CredMgmt(device)
    first_rp = credMgmt.enumerate_rps_begin()
    assert len(rp_map.keys()) == first_rp[CredentialManagement.RESULT.TOTAL_RPS]

    rk_count = 1
    first_rk = credMgmt.enumerate_creds_begin(sha256(first_rp[3]["id"].encode()))
    for i in range(1, first_rk[CredentialManagement.RESULT.TOTAL_CREDENTIALS]):
        c = credMgmt.enumerate_creds_next()
        rk_count += 1

    assert rk_count == rp_map[first_rp[3]["id"]]

    for i in range(1, first_rp[CredentialManagement.RESULT.TOTAL_RPS]):
        next_rp = credMgmt.enumerate_rps_next()

        rk_count = 1
        first_rk =credMgmt.enumerate_creds_begin(
            sha256(next_rp[3]["id"].encode())
        )
        for i in range(1, first_rk[CredentialManagement.RESULT.TOTAL_CREDENTIALS]):
            c = credMgmt.enumerate_creds_next()
            rk_count += 1

        assert rk_count == rp_map[next_rp[3]["id"]]


def CredMgmtWrongPinAuth(device):
    pin_token = PinToken(device)
    pin_protocol = PinProtocolV2()
    wrong_pt = bytearray(pin_token)
    wrong_pt[0] = (wrong_pt[0] + 1) % 256
    return CredentialManagement(device.client()._backend.ctap2, pin_protocol, bytes(wrong_pt))


def assert_cred_response_has_all_fields(cred_res):
    for i in (
        CredentialManagement.RESULT.USER,
        CredentialManagement.RESULT.CREDENTIAL_ID,
        CredentialManagement.RESULT.PUBLIC_KEY,
        CredentialManagement.RESULT.TOTAL_CREDENTIALS,
        #CredentialManagement.RESULT.CRED_PROTECT,
    ):
        assert i in cred_res


def test_get_info(info):
    assert "credMgmt" in info.options
    assert info.options["credMgmt"] == True
    assert 0x7 in info
    assert info[0x7] > 1
    assert 0x8 in info
    assert info[0x8] > 1


def test_credential_management_reports_third_party_payment(device):
    device.reset()
    ClientPin(device.client()._backend.ctap2).set_pin(PIN)
    client_data_hash = os.urandom(32)
    pin_token = ClientPin(device.client()._backend.ctap2).get_pin_token(
        PIN, permissions=ClientPin.PERMISSION.MAKE_CREDENTIAL
    )
    protocol = PinProtocolV2()
    registration = device.MC(
        client_data_hash=client_data_hash,
        options={"rk": True},
        extensions={"thirdPartyPayment": True},
        pin_uv_protocol=protocol.VERSION,
        pin_uv_param=protocol.authenticate(pin_token, client_data_hash),
    )
    registration = registration["res"]
    assert registration.auth_data.extensions["thirdPartyPayment"] is True

    credentials = CredMgmt(device).enumerate_creds(registration.auth_data.rp_id_hash)
    assert len(credentials) == 1
    assert credentials[0][CredentialManagement.RESULT.THIRD_PARTY_PAYMENT] is True

    assertion_hash = os.urandom(32)
    assertion_token = ClientPin(device.client()._backend.ctap2).get_pin_token(
        PIN, permissions=ClientPin.PERMISSION.GET_ASSERTION
    )
    assertion = device.GA(
        client_data_hash=assertion_hash,
        allow_list=[{
            "id": registration.auth_data.credential_data.credential_id,
            "type": "public-key",
        }],
        extensions={"thirdPartyPayment": True},
        pin_uv_protocol=protocol.VERSION,
        pin_uv_param=protocol.authenticate(assertion_token, assertion_hash),
    )["res"]
    assert assertion.auth_data.extensions["thirdPartyPayment"] is True

def test_get_metadata_ok(MC_RK_Res, device):
    metadata = CredMgmt(device).get_metadata()
    assert metadata[CredentialManagement.RESULT.EXISTING_CRED_COUNT] == 2
    assert metadata[CredentialManagement.RESULT.MAX_REMAINING_COUNT] >= 48

def test_enumerate_rps(MC_RK_Res, device):
    res = CredMgmt(device).enumerate_rps()
    assert len(res) == 2
    assert res[0][CredentialManagement.RESULT.RP]["id"] == "ssh:"
    assert res[0][CredentialManagement.RESULT.RP_ID_HASH] == sha256(b"ssh:")
    # Solo doesn't store rpId with the exception of "ssh:"
    assert res[1][CredentialManagement.RESULT.RP]["id"] == "xakcop.com"
    assert res[1][CredentialManagement.RESULT.RP_ID_HASH] == sha256(b"xakcop.com")

def test_enumarate_creds(MC_RK_Res, device):
    credMgmt = CredMgmt(device)
    res = credMgmt.enumerate_creds(sha256(b"ssh:"))
    assert len(res) == 1
    assert_cred_response_has_all_fields(res[0])
    res = credMgmt.enumerate_creds(sha256(b"xakcop.com"))
    assert len(res) == 1
    assert_cred_response_has_all_fields(res[0])
    res = credMgmt.enumerate_creds(sha256(b"missing.com"))
    assert not res

def test_preview_credential_management_requires_permission(device):
    device.reset()
    ctap = device.client()._backend.ctap2
    client_pin = ClientPin(ctap)
    client_pin.set_pin(PIN)
    protocol = PinProtocolV2()

    token = client_pin.get_pin_token(PIN, permissions=ClientPin.PERMISSION.CREDENTIAL_MGMT)
    response = ctap.send_cbor(0x41, {
        1: 1,
        3: protocol.VERSION,
        4: protocol.authenticate(token, b"\x01"),
    })
    assert 1 in response
    assert 2 in response

    scoped_token = client_pin.get_pin_token(
        PIN,
        permissions=ClientPin.PERMISSION.GET_ASSERTION,
        permissions_rpid="preview.example",
    )
    with pytest.raises(CtapError) as error:
        ctap.send_cbor(0x41, {
            1: 1,
            3: protocol.VERSION,
            4: protocol.authenticate(scoped_token, b"\x01"),
        })
    assert error.value.code == CtapError.ERR.PIN_AUTH_INVALID

    scoped_cm_token = client_pin.get_pin_token(
        PIN,
        permissions=ClientPin.PERMISSION.CREDENTIAL_MGMT,
        permissions_rpid="allowed.example",
    )
    rp_params = {1: sha256(b"other.example")}
    with pytest.raises(CtapError) as error:
        ctap.send_cbor(0x41, {
            1: 4,
            2: rp_params,
            3: protocol.VERSION,
            4: protocol.authenticate(scoped_cm_token, b"\x04" + cbor.encode(rp_params)),
        })
    assert error.value.code == CtapError.ERR.PIN_AUTH_INVALID

def test_enumerate_preserves_curve_explicit_algorithm(device, client_pin_set):
    rp = {"id": "curve-alias.example", "name": "Curve Alias"}
    device.doMC(rp=rp, rk=True, key_params=[{"alg": -9, "type": "public-key"}])
    credentials = CredMgmt(device).enumerate_creds(sha256(rp["id"].encode()))
    assert len(credentials) == 1
    assert dict(credentials[0][CredentialManagement.RESULT.PUBLIC_KEY])[3] == -9

def test_get_metadata_wrong_pinauth(device, MC_RK_Res):
    cmd = lambda credMgmt: credMgmt.get_metadata()
    _test_wrong_pinauth(device, cmd)

def test_rpbegin_wrong_pinauth(device, MC_RK_Res):
    cmd = lambda credMgmt: credMgmt.enumerate_rps_begin()
    _test_wrong_pinauth(device, cmd)

def test_rkbegin_wrong_pinauth(device, MC_RK_Res):
    cmd = lambda credMgmt: credMgmt.enumerate_creds_begin(sha256(b"ssh:"))
    _test_wrong_pinauth(device, cmd)

def test_rpnext_without_rpbegin(device, MC_RK_Res):
    credMgmt = CredMgmt(device)
    credMgmt.enumerate_creds_begin(sha256(b"ssh:"))
    with pytest.raises(CtapError) as e:
        credMgmt.enumerate_rps_next()
    assert e.value.code == CtapError.ERR.NOT_ALLOWED

def test_rpnext_rejects_a_different_channel(device, MC_RK_Res):
    credMgmt = CredMgmt(device)
    credMgmt.enumerate_rps_begin()
    old_cid = device.cid()
    other_cid = (old_cid + 1) & 0xffffffff
    device.set_cid(other_cid.to_bytes(4, "big"))
    try:
        with pytest.raises(CtapError) as e:
            credMgmt.enumerate_rps_next()
        assert e.value.code == CtapError.ERR.NOT_ALLOWED
    finally:
        device.set_cid(old_cid.to_bytes(4, "big"))

def test_rknext_without_rkbegin(device, MC_RK_Res):
    credMgmt = CredMgmt(device)
    credMgmt.enumerate_rps_begin()
    with pytest.raises(CtapError) as e:
        credMgmt.enumerate_creds_next()
    assert e.value.code == CtapError.ERR.NOT_ALLOWED

def test_rknext_rejects_a_different_channel(device, MC_RK_Res):
    credMgmt = CredMgmt(device)
    credMgmt.enumerate_creds_begin(sha256(b"ssh:"))
    old_cid = device.cid()
    other_cid = (old_cid + 1) & 0xffffffff
    device.set_cid(other_cid.to_bytes(4, "big"))
    try:
        with pytest.raises(CtapError) as e:
            credMgmt.enumerate_creds_next()
        assert e.value.code == CtapError.ERR.NOT_ALLOWED
    finally:
        device.set_cid(old_cid.to_bytes(4, "big"))

def test_rpnext_after_enumeration_exhausted(device, MC_RK_Res):
    credMgmt = CredMgmt(device)
    first = credMgmt.enumerate_rps_begin()
    for _ in range(1, first[CredentialManagement.RESULT.TOTAL_RPS]):
        credMgmt.enumerate_rps_next()

    with pytest.raises(CtapError) as e:
        credMgmt.enumerate_rps_next()
    assert e.value.code == CtapError.ERR.NOT_ALLOWED

def test_rknext_after_enumeration_exhausted(device, MC_RK_Res):
    credMgmt = CredMgmt(device)
    first = credMgmt.enumerate_creds_begin(sha256(b"ssh:"))
    for _ in range(1, first[CredentialManagement.RESULT.TOTAL_CREDENTIALS]):
        credMgmt.enumerate_creds_next()

    with pytest.raises(CtapError) as e:
        credMgmt.enumerate_creds_next()
    assert e.value.code == CtapError.ERR.NOT_ALLOWED

def test_delete(device):

    # create a new RK
    rp = {"id": "example_3.com", "name": "John Doe 2"}
    reg = device.doMC(rp=rp, rk=True)['res'].attestation_object

    # make sure it works
    auth = device.doGA(rp_id=rp['id'])

    # get the ID from enumeration
    credMgmt = CredMgmt(device)
    creds = credMgmt.enumerate_creds(reg.auth_data.rp_id_hash)
    for cred in creds:
        if cred[7]["id"] == reg.auth_data.credential_data.credential_id:
            break

    # delete it
    cred = {"id": cred[7]["id"], "type": "public-key"}
    credMgmt.delete_cred(cred)

    # make sure it doesn't work
    with pytest.raises(CtapError) as e:
        auth = device.doGA(rp_id=rp['id'])
    assert e.value.code == CtapError.ERR.NO_CREDENTIALS

def test_update_user_information(device, client_pin_set):
    rp = {"id": "example_update.com", "name": "Update Example"}
    user = {"id": b"user_update", "name": "before", "displayName": "Before"}
    reg = device.doMC(rp=rp, rk=True, user=user)['res'].attestation_object

    credMgmt = CredMgmt(device)
    creds = credMgmt.enumerate_creds(reg.auth_data.rp_id_hash)
    cred = next(
        c for c in creds
        if c[CredentialManagement.RESULT.CREDENTIAL_ID]["id"]
        == reg.auth_data.credential_data.credential_id
    )

    cred_id = {
        "id": cred[CredentialManagement.RESULT.CREDENTIAL_ID]["id"],
        "type": "public-key",
    }

    for wrong_user_id in (user["id"][:-1], b"", user["id"] + b"_other"):
        with pytest.raises(CtapError) as e:
            credMgmt._call(
                CredentialManagement.CMD.UPDATE_USER_INFO,
                {
                    CredentialManagement.PARAM.CREDENTIAL_ID: cred_id,
                    CredentialManagement.PARAM.USER: {
                        "id": wrong_user_id,
                        "name": "wrong",
                        "displayName": "Wrong",
                    },
                },
            )
        assert e.value.code == CtapError.ERR.INVALID_PARAMETER

    updated_user = {
        "id": user["id"],
        "name": "after",
        "displayName": "After",
    }
    credMgmt._call(
        CredentialManagement.CMD.UPDATE_USER_INFO,
        {
            CredentialManagement.PARAM.CREDENTIAL_ID: cred_id,
            CredentialManagement.PARAM.USER: updated_user,
        },
    )

    updated_creds = credMgmt.enumerate_creds(reg.auth_data.rp_id_hash)
    updated = next(
        c for c in updated_creds
        if c[CredentialManagement.RESULT.CREDENTIAL_ID]["id"] == cred_id["id"]
    )
    assert updated[CredentialManagement.RESULT.USER]["id"] == user["id"]
    assert updated[CredentialManagement.RESULT.USER]["name"] == "after"
    assert updated[CredentialManagement.RESULT.USER]["displayName"] == "After"

def test_add_delete(device):
    """ Delete a credential in the 'middle' and ensure other credentials are not affected. """

    rp = {"id": "example_4.com", "name": "John Doe 3"}
    regs = []

    # create 3 new RK's
    for i in range(0, 3):
        reg = device.doMC(rp=rp, rk=True, user=generate_random_user())['res'].attestation_object
        regs.append(reg)

    # Check they all enumerate
    credMgmt = CredMgmt(device)
    res = credMgmt.enumerate_creds(regs[1].auth_data.rp_id_hash)
    assert len(res) == 3

    # delete the middle one
    creds = credMgmt.enumerate_creds(reg.auth_data.rp_id_hash)
    for cred in creds:
        if cred[7]["id"] == regs[1].auth_data.credential_data.credential_id:
            break

    assert cred[7]["id"] == regs[1].auth_data.credential_data.credential_id

    cred = {"id": cred[7]["id"], "type": "public-key"}
    credMgmt.delete_cred(cred)

    # Check one less enumerates
    res = credMgmt.enumerate_creds(regs[0].auth_data.rp_id_hash)
    assert len(res) == 2

def test_multiple_creds_per_multiple_rps(
    device, MC_RK_Res
):
    res = CredMgmt(device).enumerate_rps()
    assert len(res) == 2

    new_rps = [
        {"id": "new_example_1.com", "name": "Example-3-creds"},
        {"id": "new_example_2.com", "name": "Example-3-creds"},
        {"id": "new_example_3.com", "name": "Example-3-creds"},
    ]

    # create 3 new credentials per RP
    for rp in new_rps:
        for i in range(0, 3):
            reg = device.doMC(rp=rp, rk=True, user=generate_random_user())

    credMgmt = CredMgmt(device)
    res = credMgmt.enumerate_rps()
    assert len(res) == 5

    for rp in res:
        if rp[3]["id"][:12] == "new_example_":
            creds = credMgmt.enumerate_creds(sha256(rp[3]["id"].encode("utf8")))
            assert len(creds) == 3

@pytest.mark.parametrize(
    "enumeration_test", [_test_enumeration, _test_enumeration_interleaved]
)
def test_multiple_enumeration(
    device, MC_RK_Res, enumeration_test
):
    """ Test enumerate still works after different commands """

    expected_enumeration = {"xakcop.com": 1, "ssh:": 1}

    enumeration_test(device, expected_enumeration)

    new_rps = [
        {"id": "example-2.com", "name": "Example-2-creds", "count": 2},
        {"id": "example-1.com", "name": "Example-1-creds", "count": 1},
        {"id": "example-5.com", "name": "Example-5-creds", "count": 5},
    ]

    # create 3 new credentials per RP
    for rp in new_rps:
        for i in range(0, rp["count"]):
            reg = device.doMC(rp={"id": rp["id"], "name": rp["name"]}, rk=True, user=generate_random_user())

        # Now expect creds from this RP
        expected_enumeration[rp["id"]] = rp["count"]

    enumeration_test(device, expected_enumeration)

@pytest.mark.parametrize(
    "enumeration_test", [_test_enumeration, _test_enumeration_interleaved]
)
def test_multiple_enumeration_with_deletions(
    device, MC_RK_Res, enumeration_test
):
    """ Create each credential in random order. Test enumerate still works after randomly deleting each credential"""

    expected_enumeration = {"xakcop.com": 1, "ssh:": 1}

    enumeration_test(device, expected_enumeration)

    new_rps = [
        {"id": "example-1.com", "name": "Example-1-creds"},
        {"id": "example-2.com", "name": "Example-2-creds"},
        {"id": "example-2.com", "name": "Example-2-creds"},
        {"id": "example-3.com", "name": "Example-3-creds"},
        {"id": "example-3.com", "name": "Example-3-creds"},
        {"id": "example-3.com", "name": "Example-3-creds"},
    ]
    random.shuffle(new_rps)

    # create new credentials per RP in random order
    for rp in new_rps:
        device.doMC(rp=rp, rk=True, user=generate_random_user())

        if rp["id"] not in expected_enumeration:
            expected_enumeration[rp["id"]] = 1
        else:
            expected_enumeration[rp["id"]] += 1

        enumeration_test(device, expected_enumeration)

    total_creds = len(new_rps)

    while total_creds != 0:
        rp = random.choice(list(expected_enumeration.keys()))

        num = expected_enumeration[rp]

        index = 0 if num == 1 else random.randint(0, num - 1)
        credMgmt = CredMgmt(device)
        cred = credMgmt.enumerate_creds(sha256(rp.encode("utf8")))[index]

        # print('Delete %d index (%d total) cred of %s' % (index, expected_enumeration[rp], rp))
        credMgmt.delete_cred({"id": cred[7]["id"], "type": "public-key"})

        expected_enumeration[rp] -= 1
        if expected_enumeration[rp] == 0:
            del expected_enumeration[rp]

        if len(list(expected_enumeration.keys())) == 0:
            break

        enumeration_test(device, expected_enumeration)

def _test_wrong_pinauth(device, cmd):

    credMgmt = CredMgmtWrongPinAuth(device)

    for i in range(2):
        with pytest.raises(CtapError) as e:
            cmd(credMgmt)
        assert e.value.code == CtapError.ERR.PIN_AUTH_INVALID
