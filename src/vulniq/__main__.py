import argparse
from pathlib import Path

from dotenv import load_dotenv

from vulniq.cli import run

##
##
def main():
    load_dotenv()
    parser = argparse.ArgumentParser(description="VulnIQ vulnerability multi-agent")
    parser.add_argument("--input", default="./examples/sample_finding.json")
    args = parser.parse_args()
    run(Path(args.input))


if __name__ == "__main__":
    main()
