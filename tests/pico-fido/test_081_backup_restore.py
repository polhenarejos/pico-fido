from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import pytest
from fido2 import cbor
from fido2.ctap import CtapError
from fido2.ctap2 import Config, Ctap2
from fido2.ctap2.pin import ClientPin, PinProtocolV2
from fido2.hid import CTAPHID


PIN = "12345678"
RESTORE = 0x02
ENCRYPTED_KEY_SIZE = 12 + 32 + 16
AUT_DISABLE = 0x0001A40F04A25ED9
AUT_ENABLE = 0x00043F56B34285E2
MSE = 0x02
UNLOCK = 0x03
NOT_ALLOWED = 0x30


@pytest.fixture
def emulator_device(device):
    if getattr(device.dev.descriptor, "serial_number", None) != "AAAAAA":
        pytest.skip("Keydev operations change persistent state; use the disposable emulator")
    device.reset()
    yield device
    device.reset()


def _restore(device, encrypted_key, pin=None, pin_auth_param=None):
    params = {1: encrypted_key}
    request = {1: RESTORE, 2: params}
    if pin is not None:
        protocol, token = pin
        request[3] = protocol.VERSION
        if pin_auth_param is None:
            pin_auth_param = protocol.authenticate(
                token,
                b"\xff" * 32 + b"\x0d" + bytes([RESTORE]) + cbor.encode(params),
            )
        request[4] = pin_auth_param
    try:
        return device.dev.call(CTAPHID.VENDOR_FIRST + 1, b"\x01" + cbor.encode(request))
    except CtapError as error:
        return bytes([error.code])


def _mse_encrypt(device, plaintext):
    for _ in range(2):
        private_key = ec.generate_private_key(ec.SECP256R1())
        public_numbers = private_key.public_key().public_numbers()
        public_key = {
            1: 2,
            3: -25,
            -1: 1,
            -2: public_numbers.x.to_bytes(32, "big"),
            -3: public_numbers.y.to_bytes(32, "big"),
        }
        response = device.dev.call(
            CTAPHID.VENDOR_FIRST + 1,
            bytes([MSE]) + cbor.encode({1: 1, 2: {2: public_key}}),
        )
        if response[0] == NOT_ALLOWED:
            continue
        assert response[0] == 0
        shared_key = cbor.decode(response[1:])[1]
        shared_public_key = ec.EllipticCurvePublicNumbers(
            int.from_bytes(shared_key[-2], "big"),
            int.from_bytes(shared_key[-3], "big"),
            ec.SECP256R1(),
        ).public_key()
        shared_secret = private_key.exchange(ec.ECDH(), shared_public_key)
        qpt = private_key.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        key_enc = HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=qpt).derive(shared_secret)
        return ChaCha20Poly1305(key_enc[12:44]).encrypt(key_enc[:12], plaintext, qpt)
    raise AssertionError("MSE session remained active after clearing it")


def _config(device, command, vendor_param, protocol, token):
    params = {1: command}
    if vendor_param is not None:
        params[2] = vendor_param
    Config(Ctap2(device.dev), protocol, token)._call(Config.CMD.VENDOR_PROTOTYPE, params)


def _enable_aut(device, data_key, protocol, token):
    _config(device, AUT_ENABLE, _mse_encrypt(device, data_key), protocol, token)


def _unlock_aut(device, data_key):
    encrypted_key = _mse_encrypt(device, data_key)
    response = device.dev.call(
        CTAPHID.VENDOR_FIRST + 1,
        bytes([UNLOCK]) + cbor.encode({1: 1, 2: {1: encrypted_key}}),
    )
    assert response[0] == 0


def _disable_aut(device, protocol, token):
    _config(device, AUT_DISABLE, None, protocol, token)


def test_restore_requires_pin_auth_and_rejects_bad_lengths(emulator_device):
    device = emulator_device
    credential = device.doMC()["res"].attestation_object.auth_data.credential_data.credential_id
    client_pin = ClientPin(device.client()._backend.ctap2)
    client_pin.set_pin(PIN)
    encrypted_key = bytes(ENCRYPTED_KEY_SIZE)

    assert _restore(device, encrypted_key)[0] == CtapError.ERR.PUAT_REQUIRED

    protocol = PinProtocolV2()
    token = client_pin.get_pin_token(PIN, permissions=ClientPin.PERMISSION.AUTHENTICATOR_CFG)
    assert _restore(device, encrypted_key, (protocol, token), bytes(32))[0] == CtapError.ERR.PIN_AUTH_INVALID

    token = client_pin.get_pin_token(PIN, permissions=ClientPin.PERMISSION.MAKE_CREDENTIAL)
    assert _restore(device, encrypted_key, (protocol, token))[0] == CtapError.ERR.PIN_AUTH_INVALID

    for length in (0, ENCRYPTED_KEY_SIZE - 1, ENCRYPTED_KEY_SIZE + 1):
        assert _restore(device, bytes(length))[0] == CtapError.ERR.INVALID_PARAMETER

    device.doGA(allow_list=[{"id": credential, "type": "public-key"}])


@pytest.mark.parametrize("pin_enabled", [False, True])
def test_restore_accepts_a_backup_sized_payload(emulator_device, pin_enabled):
    device = emulator_device
    pin = None
    if pin_enabled:
        client_pin = ClientPin(device.client()._backend.ctap2)
        client_pin.set_pin(PIN)
        token = client_pin.get_pin_token(
            PIN,
            permissions=ClientPin.PERMISSION.AUTHENTICATOR_CFG,
        )
        pin = (PinProtocolV2(), token)

    response = _restore(device, bytes(ENCRYPTED_KEY_SIZE), pin)
    assert response[0] == 0


def test_aut_disable_and_reenable_preserve_keydev(emulator_device):
    device = emulator_device
    credential = device.doMC()["res"].attestation_object.auth_data.credential_data.credential_id
    protocol = PinProtocolV2()
    client_pin = ClientPin(Ctap2(device.dev), protocol)
    client_pin.set_pin(PIN)
    data_key = bytes(range(32))

    for _ in range(2):
        token = client_pin.get_pin_token(PIN, permissions=ClientPin.PERMISSION.AUTHENTICATOR_CFG)
        _enable_aut(device, data_key, protocol, token)
        _unlock_aut(device, data_key)
        _disable_aut(device, protocol, token)
        device.doGA(allow_list=[{"id": credential, "type": "public-key"}])
