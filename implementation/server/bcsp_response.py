"""
@brief Modul pre tvorbu Bloom OCSP odpovedí.

Knižnica pyasn1 tvorí správy kompoziíciou tried. Väčšina tohto súboru teda obsahuje
triedy tvoriace finálnu Bloom OCSP odpoveď.

@note V niektorých prípadoch bolo v tomto module nutné použiť potlačenie varovaní
o kompatibilite typov,
"""

import datetime
import hashlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from pyasn1.codec.der import encoder
from pyasn1.type import namedtype, tag, univ, useful


class AlgorithmIdentifier(univ.Sequence):
    """
    @brief Trieda reprezentujúca identifikátor algoritmu.
    """

    componentType = namedtype.NamedTypes(
        namedtype.NamedType("algorithm", univ.ObjectIdentifier()),
        namedtype.OptionalNamedType("parameters", univ.Any()),
    )


class BloomResponse(univ.Sequence):
    """
    @brief Trieda reprezentujúca jadro Bloom OCSP odpovede.

    Táto trieda obsahuje väčšinu zmien vykonaných v rámci štruktúry odpovede.
    """

    componentType = namedtype.NamedTypes(
        namedtype.NamedType("bloomResponseVersion", univ.ObjectIdentifier()),
        namedtype.NamedType("thisBloomUpdate", useful.GeneralizedTime()),
        namedtype.NamedType("bitfield", univ.BitString()),
        namedtype.NamedType("certGroupIdentifier", univ.Integer()),
        namedtype.NamedType("numHashes", univ.Integer()),
    )


class ResponderID(univ.Choice):
    """
    @brief Trieda reprezentujúca identitu respondéra.
    """

    componentType = namedtype.NamedTypes(
        namedtype.NamedType(
            "byName",
            univ.Any().subtype(
                explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 1)
            ),
        ),
        namedtype.NamedType(
            "byKey",
            univ.Any().subtype(
                explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 2)
            ),
        ),
    )


class ResponseSequence(univ.SequenceOf):
    """
    @brief Trieda reprezentujúca sekvenciu odpovedí.
    """

    componentType = BloomResponse()  # type: ignore


class ResponseData(univ.Sequence):
    """
    @brief Trieda reprezentujúca dáta odpovede.
    """

    componentType = namedtype.NamedTypes(
        namedtype.OptionalNamedType(
            "version",
            univ.Integer().subtype(
                explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 0)
            ),
        ),
        namedtype.NamedType("responderID", ResponderID()),
        namedtype.NamedType("producedAt", useful.GeneralizedTime()),
        namedtype.NamedType("responses", ResponseSequence()),
        namedtype.OptionalNamedType(
            "responseExtensions",
            univ.Any().subtype(
                explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 1)
            ),
        ),
    )


class CertSequence(univ.SequenceOf):
    """
    @brief Trieda reprezentujúca sekvenciu certifikátov.
    """

    componentType = univ.Any().subtype(
        explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 0)
    )


class BasicBCSPResponse(univ.Sequence):
    """
    @brief Trieda implementujúca základné informácie o OCSP odpovedi.
    """

    componentType = namedtype.NamedTypes(
        namedtype.NamedType("tbsResponseData", ResponseData()),
        namedtype.NamedType("signatureAlgorithm", AlgorithmIdentifier()),
        namedtype.NamedType("signature", univ.BitString()),
        namedtype.OptionalNamedType("certs", CertSequence()),
    )


class ResponseBytes(univ.Sequence):
    """
    @brief Trieda reprezentujúca bajty odpovede.
    """

    tagSet = univ.Sequence.tagSet.tagExplicitly(
        tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 0)
    )
    componentType = namedtype.NamedTypes(
        namedtype.NamedType("responseType", univ.ObjectIdentifier()),
        namedtype.NamedType("response", univ.OctetString()),
    )


class BCSPResponse(univ.Sequence):
    """
    @brief Trieda reprezentujúca kompletnú štruktúru odpovede.
    """

    componentType = namedtype.NamedTypes(
        namedtype.NamedType("responseStatus", univ.Enumerated()),
        namedtype.OptionalNamedType("responseBytes", ResponseBytes()),
    )


def _extract_sha1_name(certificate: x509.Certificate) -> bytes:
    """
    @brief Pomocná funkcia pre extrakciu SHA1 hešovaného mena z certifikátu.
    @param certificate Certifikát, z ktorého má byť meno extrahované.
    @return Extrahované bajty hešovaného mena.
    """
    return hashlib.sha1(certificate.subject.public_bytes()).digest()


def _extract_sha1_key(certificate: x509.Certificate) -> bytes:
    """
    @brief Pomocná funkcia pre extrakciu SHA1 hešovaného kľúča z certifikátu.
    @param certificate Certifikát, z ktorého chceme kľúč extrahovať.
    @returns Extrahované bajty hešovaného kľúča.
    """
    return hashlib.sha1(
        certificate.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).digest()


def _get_generalized_time(
    date_time_object: datetime.datetime,
) -> useful.GeneralizedTime:
    """
    @brief Funkcia pre transformáciu časovej pečiatky do formátu vhodného pre pyasn1.
    @param date_time_object Časová pečiatka.
    @return Čas, vo formáte vhodnom pre pyasn1.
    """
    return useful.GeneralizedTime(date_time_object.strftime("%Y%m%d%H%M%SZ"))


def _sign(tbs_der: bytes, private_key) -> bytes:
    """
    @brief Funkcia pre podpísanie tela odpovede privátnym kľúčom.
    @param tbs_der Bajty odpovede na podpísanie.
    @param private_key Privátny kľúč použitý na podpísanie.
    @return Podpísaná odpoveď.
    """
    return private_key.sign(tbs_der, padding.PKCS1v15(), hashes.SHA256())


def construct(
    responder_cert: x509.Certificate,
    responder_key,
    bitfield_id: int,
    bitfield: str,
    bitfield_timestamp: datetime.datetime,
    num_hashes: int,
) -> bytes:
    """
    @brief Funkcia pre zostrojenie Bloom OCSP odpovede.

    Hlavná funkcia modulu slúžiacia k zostrojeniu Bloom OCSP odpovede na základe
    zadaných parametrov.

    @param responder_cert Certifikát respondéra.
    @param responder_key Privátny kľúč respondéra.
    @param bitfield_id Identifikátor skupiny certifikátov, ktorej informácie budú v rámci
    správy preneseené.
    @param bitfield Bitové pole nesúce zakódovanú revokačnú informáciu.
    @param bitfield_timestamp Časová pečiatka poslednej aktualizácie bitového poľa.
    @param num_hashes Počet hešovacích funkcií použitých k zahešovaniu revokačnej informácie.
    @return Odpoveď v bajtoch
    """
    # Získaj aktuálny čas pre odpoveď
    now = datetime.datetime.now(datetime.timezone.utc)

    # Vytvor identifikátor algoritmu
    algorithm_identifier = AlgorithmIdentifier()
    algorithm_identifier["algorithm"] = univ.ObjectIdentifier(
        (2, 16, 840, 1, 101, 3, 4, 2, 1)
    )
    algorithm_identifier["parameters"] = univ.Any(encoder.encode(univ.Null()))

    # Vytvor modifikované jadro Bloom OCSP odpovede s vlastným OID
    bloom_response = BloomResponse()
    bloom_response["bloomResponseVersion"] = univ.ObjectIdentifier(
        (1, 3, 6, 1, 4, 1, 99999, 10)
    )
    bloom_response["thisBloomUpdate"] = _get_generalized_time(bitfield_timestamp)
    bloom_response["bitfield"] = univ.BitString(binValue=bitfield)
    bloom_response["certGroupIdentifier"] = univ.Integer(bitfield_id)
    bloom_response["numHashes"] = univ.Integer(num_hashes)

    # Vytvor identifikátor respondéra
    responder_id = ResponderID()
    key_hash = _extract_sha1_key(responder_cert)
    encoded_key = encoder.encode(univ.OctetString(key_hash))
    responder_id["byKey"] = univ.Any(encoded_key).clone(
        tagSet=univ.Any.tagSet.tagExplicitly(
            tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 2)
        )
    )

    # Zoskup dáta na podpísanie
    tbs = ResponseData()
    tbs["responderID"] = responder_id
    tbs["producedAt"] = _get_generalized_time(now)
    tbs["responses"] = ResponseSequence()
    tbs["responses"].append(bloom_response)
    tbs_der = encoder.encode(tbs)

    # Podpíš dáta
    signature_bytes = _sign(tbs_der, responder_key)
    signature_bits = univ.BitString(hexValue=signature_bytes.hex())

    # Vytvor identifikátor podpisového algoritmu
    signature_algorithm = AlgorithmIdentifier()
    signature_algorithm["algorithm"] = univ.ObjectIdentifier(
        (1, 2, 840, 113549, 1, 1, 11)
    )
    signature_algorithm["parameters"] = univ.Any(encoder.encode(univ.Null()))

    # Zostroj podpísané jadro odpovede
    basic_bcsp_response = BasicBCSPResponse()
    basic_bcsp_response["tbsResponseData"] = tbs
    basic_bcsp_response["signatureAlgorithm"] = signature_algorithm
    basic_bcsp_response["signature"] = signature_bits

    # Zoskup odpoveď s identifikátorom
    # POZNÁMKA: Formalizované riešenie by malo pravdepodobne využívať iné OID
    response_bytes = ResponseBytes()
    response_bytes["responseType"] = univ.ObjectIdentifier(
        (1, 3, 6, 1, 5, 5, 7, 48, 1, 1)
    )
    response_bytes["response"] = univ.OctetString(encoder.encode(basic_bcsp_response))

    # Zoskup odpoveď
    bcsp_response = BCSPResponse()
    bcsp_response["responseStatus"] = univ.Enumerated(0)
    bcsp_response["responseBytes"] = response_bytes

    # Zakóduj odpoveď a zašli ju
    return encoder.encode(bcsp_response)
