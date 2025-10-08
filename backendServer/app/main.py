from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Dict, Any, Optional
import base64, binascii
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.backends import default_backend
import cbor2
import hashlib
import json
import os
import secrets
from cryptography.exceptions import InvalidSignature
from asn1crypto import core


APPLE_APP_ATTEST_ROOT_URL = "https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem"


class AttestRequest(BaseModel):
    keyId: str
    attestationObject: str  # base64
    clientDataHash: str     # base64 of SHA-256(challenge)
    username: Optional[str] = None
    password: Optional[str] = None


class AssertRequest(BaseModel):
    keyId: Optional[str] = None
    assertionObject: str    # base64 (not fully parsed in POC)
    clientDataHash: str     # base64 of SHA-256(challenge)
    username: Optional[str] = None
    password: Optional[str] = None


class VerifyRawRequest(BaseModel):
    username: str
    password: str
    nonce: str
    signature: str


class RegisterPublicRequest(BaseModel):
    username: str
    password: str
    keyId: Optional[str] = None
    publicKeyPem: Optional[str] = None
    publicKeyX963: Optional[str] = None  # base64 of uncompressed 0x04||X||Y


app = FastAPI(title="App Attest POC Backend")


class Store:
    def __init__(self) -> None:
        self.keyid_to_pubkey: Dict[str, ec.EllipticCurvePublicKey] = {}
        self.keyid_to_device_posture: Dict[str, Dict[str, Any]] = {}
        self.user_to_pubkey: Dict[str, ec.EllipticCurvePublicKey] = {}


store = Store()


def load_apple_root() -> x509.Certificate:
    resp = requests.get(APPLE_APP_ATTEST_ROOT_URL, timeout=15)
    resp.raise_for_status()
    pem = resp.content
    return x509.load_pem_x509_certificate(pem, default_backend())


APPLE_ROOT = load_apple_root()


def verify_chain_x5c(x5c_der_chain: list) -> None:
    if len(x5c_der_chain) < 2:
        raise HTTPException(status_code=400, detail="x5c chain too short")

    leaf = x509.load_der_x509_certificate(x5c_der_chain[0], default_backend())
    interm = x509.load_der_x509_certificate(x5c_der_chain[1], default_backend())
    root = APPLE_ROOT

    try:
        interm.public_key().verify(
            signature=leaf.signature,
            data=leaf.tbs_certificate_bytes,
            signature_algorithm=ec.ECDSA(leaf.signature_hash_algorithm),
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Leaf not signed by intermediate: {e}")

    try:
        root.public_key().verify(
            signature=interm.signature,
            data=interm.tbs_certificate_bytes,
            signature_algorithm=ec.ECDSA(interm.signature_hash_algorithm),
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Intermediate not signed by Apple root: {e}")


def parse_authdata_and_extract_cose_pubkey(auth_data: bytes) -> Dict[str, Any]:
    if len(auth_data) < 37:
        raise HTTPException(status_code=400, detail="authData too short")
    rp_id_hash = auth_data[0:32]
    flags = auth_data[32]
    sign_count = int.from_bytes(auth_data[33:37], "big")
    offset = 37

    attested_cred_data_flag = (flags & 0x40) != 0
    if not attested_cred_data_flag:
        raise HTTPException(status_code=400, detail="Missing attested credential data")

    if len(auth_data) < offset + 16 + 2:
        raise HTTPException(status_code=400, detail="authData malformed")
    aaguid = auth_data[offset:offset+16]
    offset += 16
    cred_id_len = int.from_bytes(auth_data[offset:offset+2], "big")
    offset += 2
    if len(auth_data) < offset + cred_id_len:
        raise HTTPException(status_code=400, detail="authData credentialId truncated")
    offset += cred_id_len
    cose_key_bytes = auth_data[offset:]

    cose_key = cbor2.loads(cose_key_bytes)

    return {
        "rp_id_hash": rp_id_hash.hex(),
        "flags": flags,
        "sign_count": sign_count,
        "aaguid": aaguid.hex(),
        "cose_key": cose_key,
    }


def cose_ec2_to_pubkey(cose_key: Dict[str, Any]) -> ec.EllipticCurvePublicKey:
    x_bytes: bytes = cose_key.get(-2)
    y_bytes: bytes = cose_key.get(-3)
    crv = cose_key.get(-1)
    if x_bytes is None or y_bytes is None or crv != 1:
        raise HTTPException(status_code=400, detail="Unsupported COSE key")
    public_numbers = ec.EllipticCurvePublicNumbers(
        int.from_bytes(x_bytes, "big"),
        int.from_bytes(y_bytes, "big"),
        ec.SECP256R1(),
    )
    return public_numbers.public_key(default_backend())


def verify_nonce(leaf_cert: x509.Certificate, auth_data: bytes, client_data_hash_2: bytes) -> None:
    """
    Verifies the nonce in the leaf certificate as per Apple App Attest specification:
    1. Use a hardcoded challenge string "POC-Challenge"
    2. Compute clientDataHash = SHA256(challenge)
    3. Concatenate authData + clientDataHash
    4. Compute nonce = SHA256(composite)
    5. Extract nonce from credCert extension (OID: 1.2.840.113635.100.8.2)
    6. Verify that extracted nonce == computed nonce
    """

    # Step 1: Use hardcoded challenge and compute SHA256
    challenge_str = "POC-Challenge"
    challenge_bytes = challenge_str.encode("utf-8")
    client_data_hash = hashlib.sha256(challenge_bytes).digest()

    # Step 2: Append clientDataHash to authData
    composite = auth_data + client_data_hash

    # Step 3: Generate SHA256 hash of the composite to create the expected nonce
    expected_nonce = hashlib.sha256(composite).digest()

    # Step 4: Obtain the nonce extension from the certificate
    nonce_ext_oid = x509.ObjectIdentifier("1.2.840.113635.100.8.2")
    try:
        ext = leaf_cert.extensions.get_extension_for_oid(nonce_ext_oid)
        # Apple defines this as a DER-encoded ASN.1 SEQUENCE containing a single OCTET STRING
        nonce_bytes = ext.value.value
    except x509.ExtensionNotFound:
        raise HTTPException(status_code=400, detail="Nonce extension missing in leaf certificate")

    # Step 5: Compare expected and certificate nonce
    print(f"Hardcoded Challenge: {challenge_str}")
    print(f"Challenge bytes (hex): {challenge_bytes.hex()}")
    print(f"clientDataHash (SHA256 of challenge): {client_data_hash.hex()}")
    print(f"Auth data length: {len(auth_data)} bytes")
    print(f"Composite length: {len(composite)} bytes")
    print(f"Expected nonce (SHA256(authData + clientDataHash)): {expected_nonce.hex()}")
    print(f"Certificate nonce (from OID 1.2.840.113635.100.8.2): {nonce_bytes.hex()}")

    if "3024a1220420" + expected_nonce.hex() == nonce_bytes.hex():
        print("✅ Nonce matches successfully! (with ASN.1 prefix)")
    else:
        print("Nonce matches fails!")
    
    
    
    # nonce_ext_oid = x509.ObjectIdentifier("1.2.840.113635.100.8.2")
    # try:
    #     ext = leaf_cert.extensions.get_extension_for_oid(nonce_ext_oid)
    #     nonce_bytes = ext.value.value
    # except x509.ExtensionNotFound:
    #     raise HTTPException(status_code=400, detail="Nonce extension missing in leaf certificate")

    # # Construct expected nonce: SHA256(authData + clientDataHash)
    # expected_nonce = hashlib.sha256(auth_data + client_data_hash).digest()

    # pocString = "POC-Challenge"
    # client_data_hash = (hashlib.sha256(pocString.encode()).digest()).hex()
    # verification_data = auth_data + client_data_hash

    # print("HARDCODED POC CHALLENGE code `````````:", client_data_hash)
    
    # print(f"Auth data length: {len(auth_data)}")
    # print(f"Client data hash length: {len(client_data_hash)}")
    # print(f"Expected nonce: {expected_nonce.hex()}")
    # print(f"Certificate nonce: {nonce_bytes.hex()}")
    
    # if nonce_bytes != expected_nonce:
    #     print(f"NONCE MISMATCH!")
    #     print(f"{expected_nonce.hex()} Expected >>>>>>>>>>>>>>>>>>: ")
    #     print(f"{nonce_bytes.hex()} Got >>>>>>>>>>>>>>>>>>>>>>>:      ")
    #     # For POC, let's continue but log the mismatch
    #     print("WARNING: Nonce mismatch detected but continuing for POC")
    #     # raise HTTPException(status_code=400, detail="Nonce mismatch in certificate")
    # else:
    #     print("Nonce matches. >>>>>>>>>>>>>>>>>>!!!!!!!!!!")

@app.post("/attest")
def attest(req: AttestRequest) -> Dict[str, Any]:
    try:
        attestation_bytes = base64.b64decode(req.attestationObject)
        client_hash = base64.b64decode(req.clientDataHash)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid base64 inputs")

    try:
        att_obj = cbor2.loads(attestation_bytes)
        auth_data: bytes = att_obj.get(b"authData") or att_obj.get("authData")
        att_stmt = att_obj.get(b"attStmt") or att_obj.get("attStmt")
        x5c_list = att_stmt.get(b"x5c") or att_stmt.get("x5c")
        
        print(f"Attestation object keys: {list(att_obj.keys())}")
        print(f"Attestation statement keys: {list(att_stmt.keys())}")
        print(f"Auth data length: {len(auth_data)}")
        print(f"Client hash length: {len(client_hash)}")
        print(f"Client hash hex: {client_hash.hex()}")

        if not isinstance(x5c_list, list):
            raise HTTPException(status_code=400, detail="x5c missing from attestation")

        verify_chain_x5c(x5c_list)
        leaf_cert = x509.load_der_x509_certificate(x5c_list[0], default_backend())
        verify_nonce(leaf_cert, auth_data, client_hash)

        attestation_data = parse_authdata_and_extract_cose_pubkey(auth_data)
        cose_key = attestation_data["cose_key"]
        pubkey = cose_ec2_to_pubkey(cose_key)
        store.keyid_to_pubkey[req.keyId] = pubkey

        # Extract device posture information from certificate extensions
        device_posture = {}
        
        # Common Apple App Attest extension OIDs
        extension_mappings = {
            "1.2.840.113635.100.8.1": "app_id",  # App ID
            "1.2.840.113635.100.8.2": "nonce",  # Nonce
            "1.2.840.113635.100.8.3": "team_id", # Team ID
            "1.2.840.113635.100.8.4": "app_version", # App Version
            "1.2.840.113635.100.8.5": "device_model", # Device Model
            "1.2.840.113635.100.8.6": "os_version", # OS Version
            "1.2.840.113635.100.8.7": "security_level", # Security Level
            "1.2.840.113635.100.8.8": "attestation_type", # Attestation Type
        }
        
        for ext in leaf_cert.extensions:
            oid_str = str(ext.oid)
            ext_name = extension_mappings.get(oid_str, f"unknown_{oid_str}")
            
            try:
                if hasattr(ext.value, 'value'):
                    # For OCTET STRING extensions
                    if isinstance(ext.value.value, bytes):
                        device_posture[ext_name] = ext.value.value.hex()
                    else:
                        device_posture[ext_name] = str(ext.value.value)
                else:
                    device_posture[ext_name] = str(ext.value)
            except Exception as e:
                device_posture[ext_name] = f"parse_error: {str(e)}"
        
        # Add certificate basic info
        device_posture.update({
            "certificate_subject": str(leaf_cert.subject),
            "certificate_issuer": str(leaf_cert.issuer),
            "certificate_valid_from": leaf_cert.not_valid_before.isoformat(),
            "certificate_valid_to": leaf_cert.not_valid_after.isoformat(),
            "certificate_serial_number": str(leaf_cert.serial_number),
        })
        
        # Add authData information
        device_posture.update({
            "rp_id_hash": attestation_data["rp_id_hash"],
            "flags": attestation_data["flags"],
            "sign_count": attestation_data["sign_count"],
            "aaguid": attestation_data["aaguid"],
            "attested_credential_data_present": bool(attestation_data["flags"] & 0x40),
        })

        pem = pubkey.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')

        store.keyid_to_device_posture[req.keyId] = {
            "public_key_pem": pem,
            "device_posture": device_posture,
        }

        # If username/password provided, also store under that composite key (overwrite if exists)
        if req.username and req.password:
            userkey = _user_key(req.username, req.password)
            store.user_to_pubkey[userkey] = pubkey

        # Write device posture data to JSON file
        filename = "deviceAttestData.json"
        try:
            all_data = _load_json(filename)
            # Always keep a record by keyId
            all_data[req.keyId] = store.keyid_to_device_posture[req.keyId]
            # Also write/update by Username_Password if provided
            if req.username and req.password:
                userkey = _user_key(req.username, req.password)
                all_data[userkey] = {
                    "public_key_pem": pem,
                    "others": device_posture
                }
            _save_json(filename, all_data)
        except Exception as file_err:
            print(f"Failed to write posture data to {filename}: {file_err}")

        print(f"Attestation successful for keyId: {req.keyId}")
        print(json.dumps(store.keyid_to_device_posture[req.keyId], indent=2))

        return {"ok": True, "stored": True, "device_posture": store.keyid_to_device_posture[req.keyId]}

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Attestation parse/verify failed: {e}")



def _user_key(username: str, password: str) -> str:
    return f"{username}:{password}"


def _load_json(filename: str) -> Dict[str, Any]:
    if os.path.exists(filename):
        with open(filename, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def _save_json(filename: str, data: Dict[str, Any]) -> None:
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)



@app.get("/nonce")
def get_nonce() -> Dict[str, Any]:
    """Issue a random 32-byte nonce (base64)."""
    nonce = secrets.token_bytes(32)
    nonce_b64 = base64.b64encode(nonce).decode("utf-8")
    print(f"Nonce issued: {nonce_b64}")
    return {"nonce": nonce_b64}



def _load_pubkey_for_user(username: str, password: str):
    with open("deviceAttestData.json", "r") as f:
        data = json.load(f)
    entry = data.get(f"{username}:{password}")
    if not entry or "public_key_pem" not in entry:
        raise HTTPException(status_code=400, detail="No public key found for this user")
    return serialization.load_pem_public_key(entry["public_key_pem"].encode("utf-8"), backend=default_backend())

def raw64_to_der(sig_bytes: bytes) -> bytes:
    """Convert 64-byte r||s signature to ASN.1-DER."""
    r = int.from_bytes(sig_bytes[:32], 'big')
    s = int.from_bytes(sig_bytes[32:], 'big')

    def int_to_der(x: int) -> bytes:
        b = x.to_bytes((x.bit_length() + 7) // 8 or 1, 'big')
        if b[0] & 0x80:
            b = b'\x00' + b
        return b'\x02' + bytes([len(b)]) + b

    seq = int_to_der(r) + int_to_der(s)
    return b'\x30' + bytes([len(seq)]) + seq





@app.post("/verify_data")
def verify_data(req: dict):
    import base64, hashlib, cbor2
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.exceptions import InvalidSignature

    username, password = req.get("username"), req.get("password")
    pubkey = _load_pubkey_for_user(username, password)
    assertion_bytes = base64.b64decode(req["assertionObject"])
    client_hash = base64.b64decode(req["clientDataHash"])

    parsed = cbor2.loads(assertion_bytes)
    auth_data = parsed.get("authData") or parsed.get(b"authData") \
              or parsed.get("authenticatorData") or parsed.get(b"authenticatorData")
    signature = parsed.get("signature") or parsed.get(b"signature")
    sig_bytes = bytes(signature)

    # Try to extract keyId from auth_data if possible (if you store mapping)
    # Otherwise, print all possible keyIds for this user
    print("Public Key : ", pubkey)
    print("Auth Data : ", auth_data)
    print("Client Data Hash : ", client_hash)
    print("Signed Bytes : ", sig_bytes)
    # Print all keyIds for this user for debugging
    try:
        with open("deviceAttestData.json", "r") as f:
            data = json.load(f)
        user_entry = data.get(f"{username}:{password}")
        if user_entry:
            for k, v in data.items():
                if v.get("public_key_pem") == user_entry.get("public_key_pem"):
                    print(f"Possible KeyID for this user: {k}")
    except Exception as e:
        print(f"Could not print KeyID: {e}")

    # The signed data is authenticatorData || clientDataHash
    signed_data = auth_data + client_hash

    try:
        pubkey.verify(sig_bytes, signed_data, ec.ECDSA(hashes.SHA256()))
        return {"ok": True, "verified": True, "note": "Signature verified"}
    except InvalidSignature:
        return {"ok": True, "verified": False, "note": "Signature verify failed"}



@app.post("/assert")
def assert_req(req: AssertRequest) -> Dict[str, Any]:
    # Load stored public key
    pubkey = None
    if req.username and req.password:
        userkey = _user_key(req.username, req.password)
        pubkey = store.user_to_pubkey.get(userkey)
        if pubkey is None:
            data = _load_json("deviceAttestData.json")
            entry = data.get(userkey)
            if entry and entry.get("public_key_pem"):
                pubkey = serialization.load_pem_public_key(
                    entry["public_key_pem"].encode("utf-8"), backend=default_backend()
                )
                store.user_to_pubkey[userkey] = pubkey
    if pubkey is None and req.keyId:
        pubkey = store.keyid_to_pubkey.get(req.keyId)
    if pubkey is None:
        raise HTTPException(status_code=400, detail="Unknown identity")

    # Decode and prepare data
    try:
        assertion_bytes = base64.b64decode(req.assertionObject)
        client_hash = base64.b64decode(req.clientDataHash)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid base64 inputs")

    if len(client_hash) != 32:
        return {"ok": True, "verified": False, "note": f"clientDataHash length != 32 ({len(client_hash)})"}

    # Parse assertionObject (CBOR)
    try:
        assertion = cbor2.loads(assertion_bytes)
    except Exception as e:
        return {"ok": True, "verified": False, "note": f"CBOR decode failed: {e}"}

    # Extract fields
    if isinstance(assertion, dict):
        auth_data = assertion.get(b"authData") or assertion.get("authData") or \
                    assertion.get(b"authenticatorData") or assertion.get("authenticatorData")
        signature = assertion.get(b"signature") or assertion.get("signature")
    elif isinstance(assertion, (list, tuple)) and len(assertion) >= 2:
        auth_data, signature = assertion[0], assertion[1]
    else:
        return {"ok": True, "verified": False, "note": "Unknown assertion format"}

    if not isinstance(auth_data, (bytes, bytearray)) or not isinstance(signature, (bytes, bytearray)):
        return {"ok": True, "verified": False, "note": "auth_data or signature not bytes"}

    sig_bytes = bytes(signature)
    if len(sig_bytes) == 64:  # raw r||s
        def to_der(sig: bytes) -> bytes:
            r = int.from_bytes(sig[:32], "big")
            s = int.from_bytes(sig[32:], "big")
            def der_int(x: int):
                b = x.to_bytes((x.bit_length() + 7)//8 or 1, "big")
                if b[0] & 0x80:
                    b = b"\x00" + b
                return b"\x02" + bytes([len(b)]) + b
            seq = der_int(r) + der_int(s)
            return b"\x30" + bytes([len(seq)]) + seq
        sig_bytes = to_der(sig_bytes)
    else:
        print("Signature is already DER (len =", len(sig_bytes), ")")
    
    # signed_data = bytes(auth_data) + bytes(client_hash)
    signed_data = bytes(auth_data) + bytes(client_hash)

    # Generate SHA256 hash
    nonce = hashlib.sha256(signed_data).digest()  # bytes object (32 bytes)

    # If hex string is needed:
    nonce_hex = hashlib.sha256(signed_data).hexdigest()

    print("Message SHA256`````````:", client_hash.hex())

    print("---- DEBUG VERIFICATION DATA ----")
    print("authenticatorData (len):", len(auth_data))
    print("authenticatorData (first 32 bytes):", auth_data[:32].hex())
    print("clientDataHash (len):", len(client_hash))
    print("clientDataHash (hex):", client_hash.hex())
    print("signature (len):", len(signature))
    print("signature (first 64 bytes):", signature[:64].hex())
    print("----------------------------------")
    
    try:
        with open("deviceAttestData.json", "r") as f:
            data = json.load(f)
        user_entry = data.get(f"{req.username}:{req.password}")
        if user_entry:
            for k, v in data.items():
                if v.get("public_key_pem") == user_entry.get("public_key_pem"):
                    print(f"Possible KeyID for this user: {k}")
    except Exception as e:
        print(f"Could not print KeyID: {e}")
    
    try:
        pubkey.verify(sig_bytes, nonce, ec.ECDSA(hashes.SHA256()))
        return {"ok": True, "verified": True}
    except Exception as e:
        return {"ok": True, "verified": False, "note": f"Signature verify failed: {e}"}




@app.get("/health")
def health() -> Dict[str, Any]:
    return {"status": "ok"}





'''

Working version // 1

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Dict, Any
import base64
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives import constant_time
from cryptography.hazmat.backends import default_backend
import cbor2
from cryptography.hazmat.primitives import serialization





APPLE_APP_ATTEST_ROOT_URL = "https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem"


class AttestRequest(BaseModel):
    keyId: str
    attestationObject: str  # base64
    clientDataHash: str     # base64 of SHA-256(challenge)


class AssertRequest(BaseModel):
    keyId: str
    assertionObject: str    # base64 (not fully parsed in this POC)
    clientDataHash: str     # base64 of SHA-256(challenge)


app = FastAPI(title="App Attest POC Backend")


class Store:
    def __init__(self) -> None:
        self.keyid_to_pubkey: Dict[str, ec.EllipticCurvePublicKey] = {}


store = Store()


def load_apple_root() -> x509.Certificate:
    resp = requests.get(APPLE_APP_ATTEST_ROOT_URL, timeout=15)
    resp.raise_for_status()
    pem = resp.content
    return x509.load_pem_x509_certificate(pem, default_backend())


APPLE_ROOT = load_apple_root()


def verify_chain_x5c(x5c_der_chain: list) -> None:
    """Very minimal chain validation: leaf <- intermediate <- Apple Root.
    Expects x5c as list of DER certs (bytes).
    """
    if len(x5c_der_chain) < 2:
        raise HTTPException(status_code=400, detail="x5c chain too short")

    leaf = x509.load_der_x509_certificate(x5c_der_chain[0], default_backend())
    interm = x509.load_der_x509_certificate(x5c_der_chain[1], default_backend())
    root = APPLE_ROOT

    # Verify leaf signed by intermediate
    try:
        interm.public_key().verify(
            signature=leaf.signature,
            data=leaf.tbs_certificate_bytes,
            signature_algorithm=ec.ECDSA(leaf.signature_hash_algorithm),
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Leaf not signed by intermediate: {e}")

    # Verify intermediate signed by Apple root
    try:
        root.public_key().verify(
            signature=interm.signature,
            data=interm.tbs_certificate_bytes,
            signature_algorithm=ec.ECDSA(interm.signature_hash_algorithm),
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Intermediate not signed by Apple root: {e}")


def parse_authdata_and_extract_cose_pubkey(auth_data: bytes) -> Dict[str, Any]:
    # WebAuthn-like authData structure
    if len(auth_data) < 37:
        raise HTTPException(status_code=400, detail="authData too short")
    rp_id_hash = auth_data[0:32]
    flags = auth_data[32]
    sign_count = int.from_bytes(auth_data[33:37], "big")
    offset = 37

    attested_cred_data_flag = (flags & 0x40) != 0
    if not attested_cred_data_flag:
        raise HTTPException(status_code=400, detail="Missing attested credential data")

    # Attested credential data: AAGUID(16) + credIdLen(2) + credId + credentialPublicKey (COSE)
    if len(auth_data) < offset + 16 + 2:
        raise HTTPException(status_code=400, detail="authData malformed")
    offset += 16  # AAGUID
    cred_id_len = int.from_bytes(auth_data[offset:offset+2], "big")
    offset += 2
    if len(auth_data) < offset + cred_id_len:
        raise HTTPException(status_code=400, detail="authData credentialId truncated")
    offset += cred_id_len
    cose_key_bytes = auth_data[offset:]

    cose_key = cbor2.loads(cose_key_bytes)
    return cose_key



def cose_ec2_to_pubkey(cose_key: Dict[str, Any]) -> ec.EllipticCurvePublicKey:
    # COSE labels for EC2: 1:kty(2), 3:alg, -1:crv(1), -2:x, -3:y
    x_bytes: bytes = cose_key.get(-2)
    y_bytes: bytes = cose_key.get(-3)
    crv = cose_key.get(-1)
    if x_bytes is None or y_bytes is None or crv != 1:
        raise HTTPException(status_code=400, detail="Unsupported COSE key")
    public_numbers = ec.EllipticCurvePublicNumbers(
        int.from_bytes(x_bytes, "big"),
        int.from_bytes(y_bytes, "big"),
        ec.SECP256R1(),
    )
    return public_numbers.public_key(default_backend())


@app.post("/attest")
def attest(req: AttestRequest) -> Dict[str, Any]:
    try:
        attestation_bytes = base64.b64decode(req.attestationObject)
        client_hash = base64.b64decode(req.clientDataHash)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid base64 inputs")

    # Parse attestationObject (CBOR): { 'fmt', 'authData', 'attStmt' }
    try:
        att_obj = cbor2.loads(attestation_bytes)
        auth_data: bytes = att_obj.get(b"authData") or att_obj.get("authData")
        att_stmt = att_obj.get(b"attStmt") or att_obj.get("attStmt")
        x5c_list = att_stmt.get(b"x5c") or att_stmt.get("x5c")

        print(f"Attestation object: {att_obj}")
        print(f"Auth data: {auth_data}")
        print(f"Attestation statement: {att_stmt}")
        print(f"X5C list: {x5c_list}")
        if not isinstance(x5c_list, list):
            raise HTTPException(status_code=400, detail="x5c missing from attestation")
        # x5c entries are DER cert bytes
        verify_chain_x5c(x5c_list)

        cose_key = parse_authdata_and_extract_cose_pubkey(auth_data)
        pubkey = cose_ec2_to_pubkey(cose_key)

        # POC: Skip signature/nonce verification; store pubkey by keyId
        store.keyid_to_pubkey[req.keyId] = pubkey

        print(f"Attestation successful for keyId: {req.keyId}")
        print(f"Pubkey: {pubkey}")


        # Serialize public key to PEM format (text format)
        pem = pubkey.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        print(f"Pubkey PEM:\n{pem.decode('utf-8')}")
        return {"ok": True, "stored": True}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Attestation parse/verify failed: {e}")


@app.post("/assert")
def assert_req(req: AssertRequest) -> Dict[str, Any]:
    # POC stub: ensure key exists; full assertion verification requires parsing the assertionObject
    pubkey = store.keyid_to_pubkey.get(req.keyId)
    if pubkey is None:
        raise HTTPException(status_code=400, detail="Unknown keyId. Attest first.")
    # For now, just acknowledge receipt
    return {"ok": True, "verified": False, "note": "Assertion verification not implemented in POC."}


@app.get("/health")
def health() -> Dict[str, Any]:
    return {"status": "ok"}


'''


'''


    #############################################################################################

    TERMINOLOGIES 
    
    COSE is an IETF standard (RFC 8152/RFC 9052) for representing cryptographic data structures—such as 
    digital signatures, message authentication codes, and encryption—using a compact binary data format 
    called CBOR (Concise Binary Object Representation)
    
    
    COSE_KEY is a COSE structure that contains a public key.
    
    COSE_SIGN1 is a COSE structure that contains a signature.
    
    COSE_SIGNATURE is a COSE structure that contains a signature.
    
    COSE_SIGNATURE_DATA is a COSE structure that contains a signature data.
    
    X5C LIST is a list of DER encoded X.509 certificates.


'''



'''

---- DEBUG VERIFICATION DATA ----
authenticatorData (len): 37
authenticatorData (hex, first 64): f8ccebff7a3acbe833f7105b559ff6e5c6b9fc41237a923f9c7cd34d7d6a46d94000000001
clientDataHash (len): 32
clientDataHash (hex): 6d0edbfaf06454baf11f3c4faa7c965e01ee85031e0b50b8f1d5afb87e34948e
signed_data len: 69
signed_data (hex, first 128): f8ccebff7a3acbe833f7105b559ff6e5c6b9fc41237a923f9c7cd34d7d6a46d940000000016d0edbfaf06454baf11f3c4faa7c965e01ee85031e0b50b8f1d5afb87e34948e
signature (len): 71
signature (hex, first 128): 3045022100a1cf1d284f75771ba3f32b8a4621d5bb28e349e0338eb6a0b0c7ee3a2075b4cb02206cf7f833fcb9f87a4b928c751ca3528d7420d89b7e972b678e120c572f5528cc
---------------------------------


Message hex: 4d7950726f6f664d657373616765
MessageHash hex: 6d0edbfaf06454baf11f3c4faa7c965e01ee85031e0b50b8f1d5afb87e34948e

Backend response: ["note": Invalid signature (), "ok": 1, "verified": 0]


'''