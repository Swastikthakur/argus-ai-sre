"""Entry point for an independently running demo microservice."""

import os
import uvicorn
from argus.demo import APPS
from argus.safety import SERVICES


def main():
    service = os.environ.get("ARGUS_SERVICE", "gateway")
    if service not in SERVICES:
        raise RuntimeError("Unsupported demo service")
    uvicorn.run(APPS[service], host="0.0.0.0", port=8080)


if __name__ == "__main__":
    main()
