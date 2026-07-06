"""
@brief Modul pre načítanie a spravovanie konfigurácie.
"""

import os
from dataclasses import dataclass
import logging

from dotenv import load_dotenv

log = logging.getLogger(__name__)


@dataclass
class AppConfiguration:
    """
    @brief Dátová trieda udržujúca aktuálnu konfigurácie serveru.
    """
    server_ip: str
    server_port: int
    responder_key_path: str
    responder_crt_path: str


def load_configuration() -> AppConfiguration | None:
    """
    @brief Pomocná funkcia pre načítanie konfigurácie aplikácie.
    @return Konfigurácia aplikácie.
    """
    load_dotenv()
    server_port_str = os.getenv("SERVER_PORT")

    try:
        server_port = int(server_port_str)
    except ValueError:
        log.error("Invalid server port specified")
        return None
    except TypeError:
        log.error("Server port cannot be None")
        return None

    server_ip = os.getenv("SERVER_IP")
    if server_ip is None:
        log.error("Server IP must be specified")
        return None

    responder_key_path = os.getenv("RESPONDER_KEY_PATH")
    responder_crt_path = os.getenv("RESPONDER_CRT_PATH")

    return AppConfiguration(
        server_ip=server_ip,
        server_port=server_port,
        responder_crt_path=responder_crt_path,
        responder_key_path=responder_key_path,
    )


config = load_configuration()
