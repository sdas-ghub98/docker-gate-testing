import subprocess
import json
import sys
import os

IMAGE_NAME = "vulnerable-app:local"

def build_docker_image():
    """Builds the local docker image from the Dockerfile."""
    print(f"🔨 Building Docker image: {IMAGE_NAME}...")
    result = subprocess.run(
        ["docker", "build", "-t", IMAGE_NAME, "."],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )
    if result.returncode != 0:
        print(f"❌ Docker build failed:\n{result.stderr}")
        sys.exit(1)
    print("✅ Docker build complete.")

def run_trivy_scan():
    """Executes Trivy scan on the image and outputs structured JSON data."""
    print(f"🔍 Executing Trivy vulnerability scan on {IMAGE_NAME}...")
    
    # We command Trivy to output in JSON format to a temporary file
    report_file = "trivy_report.json"
    
    result = subprocess.run(
        ["trivy", "image", "--format", "json", "--output", report_file, IMAGE_NAME],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )
    
    if not os.path.exists(report_file):
        print(f"❌ Trivy failed to generate a report:\n{result.stderr}")
        sys.exit(1)
        
    return report_file

def evaluate_compliance_gate(report_file):
    """Parses JSON data arrays to find Critical flaws or hardcoded secrets."""
    print("🤖 Parsing scan results against corporate security gates...")
    
    with open(report_file, "r") as f:
        data = json.load(f)
        
    failed_gate = False
    critical_count = 0
    secret_count = 0
    
    # Trivy breaks results down by targets (OS packages, programming languages, secrets)
    results = data.get("Results", [])
    
    for result in results:
        # Check 1: Scan for Vulnerabilities (CVEs)
        vulns = result.get("Vulnerabilities", [])
        for vuln in vulns:
            severity = vuln.get("Severity")
            fixed_version = vuln.get("FixedVersion")
            
            # GATE: Fail if severity is CRITICAL and a patch exists
            if severity == "CRITICAL" and fixed_version:
                critical_count += 1
                failed_gate = True
                print(f"   🚨 CRITICAL VULN FOUND: {vuln.get('VulnerabilityID')} in {vuln.get('PkgName')} (Fixed in: {fixed_version})")

        # Check 2: Scan for exposed secrets/keys
        secrets = result.get("Secrets", [])
        for secret in secrets:
            secret_count += 1
            failed_gate = True
            print(f"   🔑 EXPOSED SECRET DETECTED: {secret.get('Title')} at line {secret.get('StartLine')}")

    print("\n--- Compliance Summary ---")
    print(f"• Critical Vulnerabilities with Patches: {critical_count}")
    print(f"• Hardcoded Secrets Found: {secret_count}")
    
    if failed_gate:
        print("\n❌ VERDICT: FAIL. Image deployment blocked by security gateway rules.")
        sys.exit(1)
    else:
        print("\n✅ VERDICT: PASS. Image meets corporate baseline rules.")
        sys.exit(0)

if __name__ == "__main__":
    # Ensure Docker daemon is accessible before running
    build_docker_image()
    report = run_trivy_scan()
    evaluate_compliance_gate(report)
