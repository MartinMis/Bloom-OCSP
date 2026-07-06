"""
@brief Modul pre vytváranie, zapisovanie a upravovanie skupín certifikátov.
"""

from pathlib import Path
import logging
import json

log = logging.getLogger(__name__)

CERT_GROUP_DB_PATH = "./cert_groups.json"


def _load_cert_database(cert_group_db_path: Path, clear_after_load: bool = True) -> list | None:
    """
    @brief Pomocná funkcia pre načítanie databázy skupín certifikátov.
    @param cert_group_db_path Cesta k databáze skupín certifikátov.
    @param clear_after_load Má byť súbor po načítaní premazaný ?
    @return Načítané dáta alebo None
    """
    # Vytvor súbor s databázou skupín certifikátov, ak ešte neexistuje
    cert_group_db_path.touch(exist_ok=True)

    # Načítaj obsah databázy skupín certifikátov a následne ju premaž (prepisujeme obsah súboru)
    with cert_group_db_path.open(encoding="utf-8", mode="r+") as file:
        try:
            data = json.load(file)
            if clear_after_load:
                file.seek(0)
                file.truncate()
        except json.decoder.JSONDecodeError:
            data = None
    return data


def _save_cert_database(cert_group_db_path: Path, data: list) -> None:
    """
    @brief pomocná funkcia pre uloženie databázy skupín certifikátov.
    @param cert_group_db_path Cesta k súboru slúžiacemu ako databáza skupín certifikátov.
    @param data Dáta, ktoré zapísať do databázy.
    @deprecated Táto funkcia nie je v aktuálnom riešení používaná.
    """
    with cert_group_db_path.open(encoding="utf-8", mode="w") as file:
        json.dump(data, file)


def add_to_cert_group(cert_group_id: int | str, cert_serial_number: str) -> None:
    """
    @brief Funkcia pridá sériové číslo certifikátu do zadanej skupiny certifikátov.
    
    Pridaj sériové číslo certifikátu do skupiny certifikátov s daným ID. Pri pridávaní sú aplikované obmedzenia teda
    certifikát môže byť len v jednej skupine, inak funkcia zmenu nevykoná.

    @param cert_group_id Identifikátor skupiny, do ktorej má byť certifikát pridaný
    @param cert_serial_number Sériové číslo certifikátu, ktorý má byť pridaný do skupiny
    @deprecated Táto funkcia nie je v aktuálnom riešení používaná.
    """

    # Konvertuj cert_group_id na string ak bol zadaný, ako int
    if isinstance(cert_group_id, int):
        cert_group_id = str(cert_group_id)

    # Vytvor súbor s databázou skupín certifikátov, ak ešte neexistuje
    cert_group_db = Path(CERT_GROUP_DB_PATH)
    data = _load_cert_database(cert_group_db)

    # Ak bola databáza skupín certifikátov prázdna, vytvor si prázdny zoznam, do ktorého budeš zapisovať
    if data is None:
        log.warning("Skupina certifikátov je prázdna, vytváram novú skupinu")
        data = []

    cert_group_found = False

    # Skontroluj, či daný certifikát už nie je v ktorejkoľvek inej skupine. Ak áno, zapíš pôvodný obsah súboru naspäť
    # bez zmeny
    for cert_group in data:
        if cert_serial_number in cert_group["certificates"]:
            log.error(
                "Certifikát %s je už súčasťou skupiny %s",
                cert_serial_number,
                cert_group["cert_group_id"]
            )
            with cert_group_db.open(encoding="utf-8", mode="w") as file:
                json.dump(data, file)
            return

    # Nájdi patričnú skupinu certifikátov a pridaj do nej nový certifikát
    for cert_group in data:
        if cert_group["cert_group_id"] == cert_group_id:
            cert_group_found = True
            cert_group["certificates"].append(cert_serial_number)
            cert_group["cert_group_size"] += 1

    # Ak daná skupina certifikátov neexistuje, vytvor ju
    if not cert_group_found:
        new_cert_group = {
            "cert_group_id": cert_group_id,
            "cert_group_size": 1,
            "certificates": [
                cert_serial_number
            ]
        }
        data.append(new_cert_group)

    # Zapíš zmeny do databázy certifikátov
    _save_cert_database(cert_group_db, data)


def get_cert_group_states(cert_group_id: str | int) -> list[tuple[str, bool]]:
    """
    @brief Funkcia pre získanie stavov určitej skupiny certifikátov
    
    Funkcia vráti zoznam tuplov kde prvá hodnota je identifikátor certifikátu a druhá hodnota
    je stav certifikátu.

    @param cert_group_id Identifikátor skupiny certifikátov
    @return Zoznam stavov certifikátov v danej skupine
    """
    if isinstance(cert_group_id, int):
        cert_group_id = str(cert_group_id)

    cert_group_db = Path(CERT_GROUP_DB_PATH)
    cert_status_db_path = Path("./db.json")
    data = _load_cert_database(cert_group_db, clear_after_load=False)

    with cert_status_db_path.open(encoding="utf-8", mode="r+") as file:
        try:
            cert_status_db = json.load(file)
        except json.decoder.JSONDecodeError:
            cert_status_db = None

    revoked_certificates = []

    for cert_group in data:
        if cert_group["cert_group_id"] == cert_group_id:
            for cert in cert_group["certificates"]:
                if cert not in cert_status_db:
                    log.warning("Certificate: %s has unknown state", cert)
                elif cert_status_db[cert] == "revoked":
                    revoked_certificates.append((cert, True))
                else:
                    revoked_certificates.append((cert, False))
            break
    return revoked_certificates


def remove_from_cert_group(cert_serial_number: str) -> None:
    """
    @brief Funkcia pre odstránenie certifikátu zo skupiny.
    @param cert_serial_number Sériové číslo certifikátu.
    @deprecated Táto funkcia nie je v aktuálnej verzii implementácie používaná.
    """
    cert_group_db = Path(CERT_GROUP_DB_PATH)
    data = _load_cert_database(cert_group_db)

    for i, cert_group in enumerate(data):
        to_delete = False
        if cert_serial_number in cert_group["certificates"]:
            log.info(
                "Deleting certificate: %s from the certificate group: %s",
                cert_serial_number,
                cert_group["cert_group_id"]
            )
            cert_group["certificates"].remove(cert_serial_number)
            cert_group["cert_group_size"] -= 1
            if cert_group["cert_group_size"] <= 0:
                to_delete = True
        if to_delete:
            del data[i]

    _save_cert_database(cert_group_db, data)
