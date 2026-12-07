"""
Regression coverage for issue #46: HID traffic must not replace the applet
selected by an open CCID session.
"""

import pytest

from utils import send_apdu, transmit_apdu


OATH_AID = [0xA0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01]
OATH_INS_LIST = 0xA1
OATH_INS_RESET = 0x04
OATH_INS_VERIFY_HOTP = 0xB1
OATH_INS_VERIFY_PIN = 0xB2
OATH_INS_SET_PIN = 0xB4
OATH_PIN = list(b"654321")


def oath_status(card, instruction):
    _, sw1, sw2 = transmit_apdu(card, [0x00, instruction, 0x00, 0x00, 0x00, 0x00])
    return sw1, sw2


def test_ctap2_get_info_keeps_ccid_applet_selected(ccid_card, device):
    send_apdu(ccid_card, 0xA4, p1=0x04, p2=0x00, data=OATH_AID)
    before = send_apdu(ccid_card, OATH_INS_LIST, p1=0x00, p2=0x00)

    device.client()._backend.ctap2.get_info()

    assert send_apdu(ccid_card, OATH_INS_LIST, p1=0x00, p2=0x00) == before


def test_oath_pin_context_is_cleared_across_hid(ccid_card, device):
    send_apdu(ccid_card, 0xA4, p1=0x04, p2=0x00, data=OATH_AID)

    if oath_status(ccid_card, OATH_INS_VERIFY_HOTP) == (0x69, 0x82):
        pytest.skip("OATH already has an access code or OTP PIN")
    assert oath_status(ccid_card, OATH_INS_VERIFY_HOTP) == (0x6A, 0x80)
    if send_apdu(ccid_card, OATH_INS_LIST, p1=0x00, p2=0x00):
        pytest.skip("OATH already contains credentials")

    pin_data = [0x80, len(OATH_PIN)] + OATH_PIN
    try:
        send_apdu(ccid_card, OATH_INS_SET_PIN, p1=0x00, p2=0x00, data=pin_data)
        send_apdu(ccid_card, OATH_INS_VERIFY_PIN, p1=0x00, p2=0x00, data=pin_data)
        assert oath_status(ccid_card, OATH_INS_VERIFY_HOTP) == (0x6A, 0x80)

        device.client()._backend.ctap2.get_info()

        assert oath_status(ccid_card, OATH_INS_VERIFY_HOTP) == (0x69, 0x82)
        send_apdu(ccid_card, OATH_INS_VERIFY_PIN, p1=0x00, p2=0x00, data=pin_data)
        assert oath_status(ccid_card, OATH_INS_VERIFY_HOTP) == (0x6A, 0x80)
    finally:
        send_apdu(ccid_card, 0xA4, p1=0x04, p2=0x00, data=OATH_AID)
        send_apdu(ccid_card, OATH_INS_RESET, p1=0xDE, p2=0xAD)
