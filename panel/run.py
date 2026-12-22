"""Start the Veritas panel.

    python run.py                  # http://127.0.0.1:8000
    python run.py --host 0.0.0.0   # reachable from other machines (put it behind HTTPS)
"""

import argparse

import uvicorn

from app.main import create_app

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Veritas panel")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    print(f"\n  Veritas panel -> http://{args.host}:{args.port}\n")
    uvicorn.run(create_app(), host=args.host, port=args.port, proxy_headers=True)
