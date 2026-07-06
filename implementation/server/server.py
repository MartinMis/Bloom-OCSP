"""
@brief Hlavný modul. Spúšťa server respondéra
"""

import logging

import uvicorn
from fastapi import FastAPI

from responders.ocsp import basic_ocsp_router
from responders.bcsp import basic_bcsp_router
from configuration import config

log = logging.getLogger(__name__)

app = FastAPI()

app.include_router(basic_ocsp_router)
app.include_router(basic_bcsp_router)


if __name__ == "__main__":
    server_port: int = config.server_port
    server_ip: str = config.server_ip
    log.info(
        "Spúšťam respondéra s IP %s na porte %s",
        str(server_ip),
        str(server_port),
    )
    uvicorn.run("server:app", host=server_ip, port=server_port, workers=4)
