"""
@brief Modul pre vytváranie štandardných OCSP odpovedí.
"""

from datetime import timezone, timedelta, datetime
import json

from fastapi import APIRouter, Request, Response
from cryptography import x509
from cryptography.x509 import ocsp
from cryptography.hazmat.primitives import serialization, hashes

from .common import responder_identity

basic_ocsp_router = APIRouter(tags=["ocsp"])

@basic_ocsp_router.post("/")
async def verify(request: Request):
    """
    @brief Koncový bod pre overenie certifikátu prostredníctvom OCSP dopytu.
    @param request Prijatý dopyt na overenie.
    @return OCSP odpoveď.
    """

    der = await request.body()
    ocsp_request = ocsp.load_der_ocsp_request(der)

    serial_number = ocsp_request.serial_number
    serial_hex = format(serial_number, "x")
    print(f"Serial hex: {serial_hex}")

    verify = False

    with open("db.json", encoding="utf-8") as f:
        db = json.load(f)

        verify = db.get(str(serial_number)) == "good"

        
        builder = ocsp.OCSPResponseBuilder()

        if verify:
            builder = builder.add_response(
                cert=responder_identity.cert,
                issuer=responder_identity.cert,
                algorithm=hashes.SHA1(),
                cert_status=ocsp.OCSPCertStatus.GOOD,
                this_update=datetime.now(timezone.utc),
                next_update=None,
                revocation_time=None,
                revocation_reason=None,
            )
        else:
            builder = builder.add_response(
                cert=responder_identity.cert, 
                issuer=responder_identity.cert,
                algorithm=hashes.SHA1(),
                cert_status=ocsp.OCSPCertStatus.REVOKED,
                this_update=datetime.now(timezone.utc),
                next_update=None,
                revocation_time=datetime.now(timezone.utc) - timedelta(days=1),
                revocation_reason=x509.ReasonFlags.key_compromise,
            )

        builder = builder.responder_id(
            ocsp.OCSPResponderEncoding.HASH,
            responder_identity.cert,
        )

        ocsp_response = builder.sign(
            private_key=responder_identity.key,
            algorithm=hashes.SHA256(),
        )

        response_bytes = ocsp_response.public_bytes(serialization.Encoding.DER)

        return Response(
            content=response_bytes, media_type="application/ocsp-response", status_code=200
        )
