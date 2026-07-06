"""
@brief Modul implementujúci respondér pre Bloom OCSP.
"""

from datetime import datetime

from fastapi import APIRouter, Request, Response
from cryptography.x509 import ocsp

from cert_groups import get_cert_group_states
from bloom_filter import BloomFilter
import datetime
from bcsp_response import construct

from .common import responder_identity

basic_bcsp_router = APIRouter(prefix="/bloom", tags=["bcsp"])


def construct_bitfield(cert_group_id: str) -> tuple[list[int], int] | None:
    """
    @brief Funkcia pre vytvorenie bitového pola pre danú certifikátovú skupinu.
    @param cert_group_id Identifikátor certifikátovej skupiny.
    @return Vytvorené bitové pole a počet hešov alebo None ak funkcia zlyhá
    """
    cert_states = get_cert_group_states(cert_group_id)

    error_rate = 0.1
    error_rate_adjustment_factor = 0.9
    revoked_count = sum(1 for _, v in cert_states if v)

    # Kvôli matematike musí byť kapacita vytvoreného Bloomovho filtra aspoň 1
    if (revoked_count <= 0):
        revoked_count = 1

    constructed = False
    num_adjustments = 0
    while not constructed:
        print(f"Creating bloom filter with capacity {revoked_count} and fpr: {error_rate}")
        bf = BloomFilter(revoked_count, error_rate)
        for state in cert_states:
            if state[1]:
                bf.encode(state[0])
        constructed = True
        for state in cert_states:
            if state[1] != bf.verify(state[0]):
                num_adjustments += 1
                error_rate *= error_rate_adjustment_factor
                constructed = False
                break
        if constructed:
            print(f"Total number of adjustments was: {num_adjustments}")
            return bf.get_bitfield(), bf.get_num_hashes()
    return None


@basic_bcsp_router.post("/")
async def verify(request: Request):
    """
    @brief Koncový bod pre overenie certifikátu prostredníctvom Bloom OCSP dopytu.
    @param request Prijatý dopyt na overenie.
    @return Bloom OCSP odpoveď.
    """

    der = await request.body()
    ocsp_request = ocsp.load_der_ocsp_request(der)

    serial_number = ocsp_request.serial_number
    serial_hex = format(serial_number, "x")
    cert_group_id = int(serial_hex, 16)
    print(f"Dopytované ID skupiny (numericky): {cert_group_id}")
    print(f"Dopytované ID skupiny (hex): {serial_hex}")

    bitfield, num_hashes = construct_bitfield(str(cert_group_id))

    response = construct(
        responder_identity.cert,
        responder_identity.key,
        cert_group_id,
        bitfield,
        datetime.datetime.now(),
        num_hashes,
    )

    return Response(
        content=response, media_type="application/bcsp-response", status_code=200
    )