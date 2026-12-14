from dotenv import load_dotenv

# Load .env before importing modules that instantiate settings.
load_dotenv()

from vulniq.cli import main

if __name__ == "__main__":
    main()
