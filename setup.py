"""Setup configuration for SOC Triage Agent."""
from setuptools import setup, find_packages

with open("requirements.txt") as f:
    requirements = [line.strip() for line in f if line.strip() and not line.startswith("#")]

setup(
    name="soc-triage-agent",
    version="1.0.0",
    description="AI-powered SOC Triage Agent built on IBM watsonx.ai Granite models",
    long_description=open("README.md").read() if __import__("os").path.exists("README.md") else "",
    long_description_content_type="text/markdown",
    author="SOC Triage Agent Team",
    python_requires=">=3.10",
    packages=find_packages(where="."),
    package_dir={"": "."},
    include_package_data=True,
    package_data={
        "data": ["*.json"],
    },
    install_requires=requirements,
    entry_points={
        "console_scripts": [
            "soc-triage-agent=demo:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
)
