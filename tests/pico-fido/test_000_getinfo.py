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


import json
import os
import re
from pathlib import Path

import pytest
from fido2.client import CtapError
from fido2.ctap2.pin import ClientPin, PinProtocolV2


PIN = "12345678"
REPO_ROOT = Path(__file__).resolve().parents[2]


def test_getinfo(device):
    pass


def test_get_info_version(info):
    assert "FIDO_2_0" in info.versions
    assert "FIDO_2_2" not in info.versions
    assert "FIDO_2_3" in info.versions


def test_get_info_prefers_pin_uv_protocol_2(info):
    assert info.pin_uv_protocols[:2] == [2, 1]


def test_get_info_algorithm_cbor_and_preference_order(info):
    algorithms = info.algorithms
    algorithm_ids = [item["alg"] for item in algorithms]
    assert len(algorithm_ids) == len(set(algorithm_ids))
    assert all(item == {"alg": item["alg"], "type": "public-key"} for item in algorithms)

    for fully_specified, legacy in [(-52, -36), (-51, -35), (-9, -7), (-19, -8)]:
        if fully_specified in algorithm_ids and legacy in algorithm_ids:
            assert algorithm_ids.index(fully_specified) < algorithm_ids.index(legacy)


def test_get_info_matches_static_metadata(info):
    metadata = json.loads((REPO_ROOT / "metadata" / "pico-fido.metadata.json").read_text(encoding="utf-8"))
    get_info = metadata["authenticatorGetInfo"]
    metadata_algorithms = {item["alg"] for item in get_info["algorithms"]}
    firmware_algorithms = {item["alg"] for item in info.algorithms}

    assert firmware_algorithms.issubset(metadata_algorithms)
    assert info.firmware_version == get_info["firmwareVersion"]
    assert info.max_msg_size == get_info["maxMsgSize"]
    assert info.pin_uv_protocols == get_info["pinUvAuthProtocols"]
    assert info.transports == get_info["transports"]


def test_static_metadata_matches_firmware_get_info_constants():
    metadata = json.loads((REPO_ROOT / "metadata" / "pico-fido.metadata.json").read_text(encoding="utf-8"))
    get_info = metadata["authenticatorGetInfo"]
    version_source = (REPO_ROOT / "src" / "fido" / "version.h").read_text(encoding="utf-8")
    version = int(re.search(r"#define PICO_FIDO_VERSION (0x[0-9a-fA-F]+)", version_source).group(1), 16)
    assert metadata["authenticatorVersion"] == get_info["firmwareVersion"] == version

    assert "FIDO_2_2" not in get_info["versions"]
    assert get_info["versions"][-1] == "FIDO_2_3"
    assert get_info["pinUvAuthProtocols"] == [2, 1]
    assert get_info["maxMsgSize"] == (64 - 7) + 128 * (64 - 5)
    assert get_info["transports"] == ["usb", "smart-card"]
    assert get_info["transportsForReset"] == get_info["transports"]

    algorithm_ids = [item["alg"] for item in get_info["algorithms"]]
    assert algorithm_ids == [-48, -49, -50, -52, -36, -53, -51, -35, -9, -7, -19, -8, -47, -265, -267, -268]
    assert len(algorithm_ids) == len(set(algorithm_ids))
    for algorithm in (-9, -7, -52, -36, -51, -35, -19, -8):
        assert algorithm in algorithm_ids
    for fully_specified, legacy in [(-52, -36), (-51, -35), (-9, -7), (-19, -8)]:
        assert algorithm_ids.index(fully_specified) < algorithm_ids.index(legacy)

    ctap_header = (REPO_ROOT / "src" / "fido" / "ctap.h").read_text(encoding="utf-8")
    vendor_commands = {
        name: int(value, 16)
        for name, value in re.findall(r"^#define (CTAP_CONFIG_\w+)\s+(0x[0-9a-fA-F]+)$", ctap_header, re.MULTILINE)
    }
    get_info_source = (REPO_ROOT / "src" / "fido" / "cbor_get_info.c").read_text(encoding="utf-8")
    vendor_block = get_info_source.split("cbor_encoder_create_array(&mapEncoder, &arrayEncoder, 9)", 1)[1].split("cbor_encoder_close_container(&mapEncoder, &arrayEncoder)", 1)[0]
    vendor_order = re.findall(r"cbor_encode_uint\(&arrayEncoder, (CTAP_CONFIG_\w+)\)", vendor_block)
    assert [vendor_commands[name] for name in vendor_order] == get_info["vendorPrototypeConfigCommands"]
    assert "encIdentifier" not in get_info
    assert "encCredStoreState" not in get_info
    assert "PicoKeys" in metadata["description"]
    assert metadata["friendlyNames"]["en-US"] == "Pico FIDO"


def test_get_info_ctap_23_fields_are_well_formed(device, info):
    assert info.enc_cred_store_state is not None
    assert len(info.enc_cred_store_state) == 32  # AES-CBC IV || one ciphertext block

    refreshed_info = device.client()._backend.ctap2.get_info()
    assert refreshed_info.enc_cred_store_state is not None
    assert refreshed_info.enc_cred_store_state != info.enc_cred_store_state


def test_get_info_advertises_supported_config_subcommands(info):
    assert info.authenticator_config_commands is not None
    assert {0x01, 0x02, 0x03, 0xFF}.issubset(info.authenticator_config_commands)


def test_enc_cred_store_state_changes_with_resident_credentials(device):
    device.reset()
    ctap = device.client()._backend.ctap2
    client_pin = ClientPin(ctap)
    client_pin.set_pin(PIN)
    persistent_token = client_pin.get_pin_token(
        PIN,
        permissions=ClientPin.PERMISSION.PERSISTENT_CREDENTIAL_MGMT,
    )
    make_credential_token = client_pin.get_pin_token(
        PIN,
        permissions=ClientPin.PERMISSION.MAKE_CREDENTIAL,
    )
    before = ctap.get_info().get_cred_store_state(persistent_token)

    client_data_hash = os.urandom(32)
    device.MC(
        client_data_hash=client_data_hash,
        options={"rk": True},
        pin_uv_protocol=PinProtocolV2.VERSION,
        pin_uv_param=PinProtocolV2().authenticate(
            make_credential_token, client_data_hash
        ),
    )

    after = ctap.get_info().get_cred_store_state(persistent_token)
    assert before is not None
    assert after is not None
    assert len(before) == 16
    assert after != before


def test_Check_pin_protocols_field(info):
    if len(info.pin_uv_protocols):
        assert sum(info.pin_uv_protocols) > 0


def test_Check_options_field(info):
    for x in info.options:
        assert info.options[x] in [True, False]
