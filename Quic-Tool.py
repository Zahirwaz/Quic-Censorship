import sys
import logging
import warnings

# Suppress aioquic and asyncio stream debug/info/warning messages
logging.getLogger("aioquic").setLevel(logging.ERROR)
logging.getLogger("asyncio").setLevel(logging.ERROR)

# Suppress ResourceWarnings like "StreamWriter.__del__"
warnings.filterwarnings("ignore", category=ResourceWarning)


# Custom header for research transparency
CUSTOM_HEADERS = [
    (b"x-research-notice", 
     b"This request is part of a research experiment. No harm is intended. Please contact zahir.wazeer@proton.me if you want to opt-out.")
]


sys.path.append("C:/Users/zahir/aioquic/examples")


# Reads domains from a text file
# remove empty lines and any extra spaces

def load_domains(file_path):
    domain_list = []  # create an empty list to store domains

    # open the file and read each line
    with open(file_path, "r") as file:
        for line in file:
            domain = line.strip()  # remove spaces and newline characters
            if domain:  # check if the line is not empty
                domain_list.append(domain)  # add the cleaned domain to the list
                
# return the final list of domains
    return domain_list  


# set the file path of the domain list
file_path = "domains.txt"

# call the function to load domains
domains = load_domains(file_path)

# print how many domains were loaded
print("Total domains loaded:", len(domains))

# print the first 5 domains to check
print(domains[:5])


# Pauses the program for a short time between requests
# It uses asyncio to avoid blocking the whole program

import asyncio  # needed for asynchronous delay

# delay time in seconds
delay_between_requests = 1.0  # 1 second

# function that waits for the delay
async def wait_before_next_request():
    await asyncio.sleep(delay_between_requests)

## Module 3: QUIC Probe using aioquic + fallback ALPN logic


import asyncio
from aioquic.asyncio.client import connect
from aioquic.quic.configuration import QuicConfiguration
from aioquic.h3.connection import H3_ALPN
from aioquic.h3.events import HeadersReceived
from http3_client import HttpClient  # Loaded from cloned aioquic/examples

async def probe_quic(domain):
    try:
        return await asyncio.wait_for(_probe_quic_internal(domain), timeout=12)
    except asyncio.TimeoutError:
        return {"domain": domain, "quic_success": False, "alpn": None, "status_code": None, "error": "timeout"}

async def _probe_quic_internal(domain):
    ## Build the full URL for the target
    url = f"https://{domain}/"

    ## Prepare QUIC configuration with HTTP/3 ALPN
    configuration = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN)

    try:
        ## Connect to the host using QUIC and your custom HttpClient
        async with connect(
            host=domain,
            port=443,
            configuration=configuration,
            create_protocol=HttpClient
        ) as client:
            http_client = client  

            ## Send GET request
            events = await http_client.get(url)

            ## Parse response headers to find status code
            status_code = None
            for event in events:
                if isinstance(event, HeadersReceived):
                    for name, value in event.headers:
                        if name == b":status":
                            status_code = int(value)

            ## Try to extract ALPN
            alpn = None
            try:
                alpn = http_client._quic._network_paths[0].tls.application_protocol
            except Exception:
                ## If we can't access ALPN, assume h3 if response was successful
                if status_code is not None and 100 <= status_code < 600:
                    alpn = "h3"

            ## Return result
            return {
                "domain": domain,
                "quic_success": True,
                "alpn": alpn,
                "status_code": status_code,
                "error": None
            }

    except Exception as e:
        ## If anything fails, log it
        return {
            "domain": domain,
            "quic_success": False,
            "alpn": None,
            "status_code": None,
            "error": str(e)
        }


# Module 4: QUIC Handshake Analyzer 

import asyncio
import warnings
from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration

# Suppress known harmless warnings from aioquic
warnings.filterwarnings("ignore", category=ResourceWarning)

async def analyze_handshake(domain):
    try:
        return await asyncio.wait_for(_analyze_handshake_internal(domain), timeout=5)
    except asyncio.TimeoutError:
        return {"domain": domain, "handshake_success": False, "error": "timeout"}

async def _analyze_handshake_internal(domain):
    # Try raw domain first, fall back to www.domain if raw fails
    original_domain = domain
    tried_www = False
    while True:
        try_domain = domain if not tried_www else ("www." + original_domain if not original_domain.startswith("www.") else original_domain)
        configuration = QuicConfiguration(is_client=True, alpn_protocols=["h3"])
        try:
            async with connect(
                host=try_domain,
                port=443,
                configuration=configuration,
                wait_connected=True
            ) as connection:
                protocol = connection._quic
                handshake_success = protocol._handshake_complete
                return {
                    "domain": try_domain,
                    "handshake_success": handshake_success,
                    "error": None if handshake_success else "Handshake failed"
                }
        except Exception as e:
            if not tried_www:
                tried_www = True
                continue
            return {"domain": try_domain, "handshake_success": False, "error": str(e)}

    configuration = QuicConfiguration(
        is_client=True,
        alpn_protocols=["h3"]
    )

    try:
        async with connect(
            host=domain,
            port=443,
            configuration=configuration,
            wait_connected=True
        ) as connection:
            protocol = connection._quic

            # Determine handshake status
            handshake_success = protocol._handshake_complete

            return {
                "domain": domain,
                "handshake_success": handshake_success,
                "error": None if handshake_success else "Handshake failed"
            }

    except Exception as e:
        return {
            "domain": domain,
            "handshake_success": False,
            "error": str(e)
        }


# Module 5: TCP/TLS Fallback Probe (runs only if QUIC failed)
# Tries HTTP/2 first; if that fails for any reason, retries with HTTP/1.1.
# There is a time out running for quic and tcp/tls

import httpx
import asyncio

async def probe_tcp_tls_if_quic_failed(quic_result):
    try:
        return await asyncio.wait_for(_probe_tcp_tls_if_quic_failed_internal(quic_result), timeout=5)
    except asyncio.TimeoutError:
        return {"domain": quic_result.get('domain'), "tcp_tls_ran": True, "tcp_tls_success": False, "http_version": None, "status_code": None, "error": "timeout", "note": "timeout"}

async def _probe_tcp_tls_if_quic_failed_internal(quic_result):
    
    ###Run TCP/TLS probe only if QUIC failed.
  

    # If QUIC worked, don't run TCP/TLS
    if quic_result.get("quic_success", False):
        return {
            "domain": quic_result["domain"],
            "tcp_tls_ran": False,
            "tcp_tls_success": None,
            "http_version": None,
            "status_code": None,
            "error": None,
            "note": "QUIC succeeded, TCP/TLS not needed",
        }

    # Build URL
    domain = quic_result["domain"]
    url = domain if domain.startswith("http") else f"https://{domain}/"

    # Prepare result
    result = {
        "domain": domain,
        "tcp_tls_ran": True,
        "tcp_tls_success": False,
        "http_version": None,
        "status_code": None,
        "error": None,
        "note": "QUIC failed, running TCP/TLS probe",
    }
# an async function that tries to fetch the given URL.
# It makes a web request using httpx/with HTTP/2 on or off depending on http2_enabled.
    
    async def try_request(http2_enabled: bool):
        async with httpx.AsyncClient(http2=http2_enabled, verify=False, timeout=8) as client:
            return await client.get(url)

    # Try HTTP/2 first
    try:
        resp = await try_request(http2_enabled=True)
        result["tcp_tls_success"] = True
        result["http_version"] = resp.http_version      # e.g., "HTTP/2" or "HTTP/1.1"
        result["status_code"] = resp.status_code
        return result

    except Exception as e1:
        # If HTTP/2 client fails for any reason, try HTTP/1.1
        try:
            resp = await try_request(http2_enabled=False)
            result["tcp_tls_success"] = True
            result["http_version"] = resp.http_version
            result["status_code"] = resp.status_code
            result["note"] += " (HTTP/2 failed; fell back to HTTP/1.1)"
            return result
        except Exception as e2:
            result["error"] = f"HTTP/2 error: {e1}; HTTP/1.1 error: {e2}"
            return result


# Orchestrator for a single domain: run QUIC first, then TCP/TLS only if QUIC fails.
# Returns a single record.

async def probe_domain(domain: str):
    quic = await probe_quic(domain)                           # Module 3
    tcp  = await probe_tcp_tls_if_quic_failed(quic)           # Module 5 (only runs if needed)
    hs_result = await analyze_handshake(domain)               

    # Build a merged record
    merged = {
        "domain": quic.get("domain", domain),

        # QUIC fields
        "quic_success": quic.get("quic_success"),
        "quic_alpn": quic.get("alpn"),
        "quic_status_code": quic.get("status_code"),
        "quic_error": quic.get("error"),

        # TCP/TLS fields
        "tcp_tls_ran": tcp.get("tcp_tls_ran"),
        "tcp_tls_success": tcp.get("tcp_tls_success"),
        "tcp_http_version": tcp.get("http_version"),
        "tcp_status_code": tcp.get("status_code"),
        "tcp_error": tcp.get("error"),
        "tcp_note": tcp.get("note"),

        # Handshake analyzer fields
        "hs_run": True,
        "hs_success": hs_result.get("handshake_success"),
        "hs_error": hs_result.get("error"),
    }

    # verdict to triage later
    if merged["quic_success"]:
        merged["verdict"] = "QUIC_OK"
    elif merged["tcp_tls_success"]:
        merged["verdict"] = "QUIC_FAIL_TCP_OK (possible QUIC-specific block)"
    else:
        merged["verdict"] = "BOTH_FAIL (site down or fully blocked)"

    return merged


# Module 7: Output Logger (CSV + JSONL)
import os, csv, json, socket, time
from datetime import datetime

def _now_iso():
    return datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")

def _default_outdir():
    return f"runs_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"

class OutputLogger:
    
   ### Minimal logger that writes each probe record to CSV and JSONL.
   ### Creates a new output folder automatically.
   ### Writes CSV header once.
   ### Appends JSONL alongside
    # Keep the header flat and consistent with merged record
    HEADER = [
        "timestamp","vantage_host","domain",
        "quic_success","quic_alpn","quic_status_code","quic_error",
        "tcp_tls_ran","tcp_tls_success","tcp_http_version","tcp_status_code","tcp_error","tcp_note",
        "hs_run","hs_success","hs_error",
        "verdict","elapsed_ms"
    ]

    def __init__(self, out_dir: str | None = None):
        self.out_dir = out_dir or _default_outdir()
        os.makedirs(self.out_dir, exist_ok=True)

        self.csv_path   = os.path.join(self.out_dir, "results.csv")
        self.jsonl_path = os.path.join(self.out_dir, "results.jsonl")

        # open CSV once and write header
        self._csv_file = open(self.csv_path, "w", newline="", encoding="utf-8")
        self._writer   = csv.DictWriter(self._csv_file, fieldnames=self.HEADER)
        self._writer.writeheader()

        # open JSONL once -append a line per record
        self._jsonl_file = open(self.jsonl_path, "w", encoding="utf-8")

        # cache vantage hostname
        self._host = socket.gethostname()

    def log(self, rec: dict):
        
       
        # add/normalize common fields
    
        rec = dict(rec)  # shallow copy
        rec.setdefault("timestamp", _now_iso())
        rec.setdefault("vantage_host", self._host)

        # ensure all header keys exist
        row = {k: rec.get(k, None) for k in self.HEADER}

        # CSV
        self._writer.writerow(row)
        self._csv_file.flush()

        # JSONL - store the full record
        self._jsonl_file.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self._jsonl_file.flush()

    def close(self):
        try:
            self._csv_file.close()
        except Exception:
            pass
        try:
            self._jsonl_file.close()
        except Exception:
            pass

    def paths(self):
        return {"csv": self.csv_path, "jsonl": self.jsonl_path, "dir": self.out_dir}


import asyncio

async def run_batch(domains: list[str], delay_sec: float = 0.5, out_dir: str | None = None):
    logger = OutputLogger(out_dir)
    try:
        for i, d in enumerate(domains, 1):
            d = d.strip()
            if not d or d.startswith("#"):
                continue

            rec = await probe_domain(d)   # uses Module 3 + 5 merge logic
            logger.log(rec)

            if delay_sec and i < len(domains):
                await asyncio.sleep(delay_sec)

        print("Saved:", logger.paths())
        return logger.paths()
    finally:
        logger.close()


import csv

def save_results(results, output_file):
   
   # Save probing results into a CSV file.
   # results should be a list of dictionaries.
  
    if not results:
        return
    
    keys = results[0].keys()
    with open(output_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        writer.writerows(results)


## CLI Wrapper 
import argparse
from tqdm.asyncio import tqdm_asyncio

async def run_all(domains, rate_limit=100):  
    # rate_limit = how many concurrent probes at once
    sem = asyncio.Semaphore(rate_limit)

    async def sem_task(domain):
        async with sem:
            return await probe_domain(domain)

    tasks = [sem_task(d) for d in domains]

    # Use tqdm to show progress bar
    results = await tqdm_asyncio.gather(*tasks, desc="Probing domains", total=len(tasks))
    return results


def main():
    parser = argparse.ArgumentParser(description="QUIC/TCP censorship probing tool")
    parser.add_argument("--domains", required=True,
                        help="Path to a text file containing domains (one per line)")
    parser.add_argument("--output", required=True,
                        help="Path to save the results (CSV format)")
    parser.add_argument("--concurrency", type=int, default=100,
                        help="How many domains to probe in parallel (default: 100)")
    args = parser.parse_args()

    # Load domains
    domains = load_domains(args.domains)

    # Run probe concurrently
    results = asyncio.run(run_all(domains, rate_limit=args.concurrency))

    # Save results
    save_results(results, args.output)

if __name__ == "__main__":
    main()
