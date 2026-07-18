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

def run_trivy_cis_scan():
    """Executes Trivy mapped specifically to the CIS Docker Benchmark specification."""
    print(f"🔍 Executing CIS Docker Compliance validation on {IMAGE_NAME}...")
    report_file = "trivy_cis_report.json"
    
    # TUNING STEP: We append the --compliance flag targeting the docker-cis standard
    cmd = [
        "trivy", "image", 
        "--compliance", "docker-cis-1.6.0", 
        "--format", "json", 
        "--output", report_file, 
        IMAGE_NAME
    ]
    
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    
    if not os.path.exists(report_file):
        print(f"❌ Trivy compliance generation failed:\n{result.stderr}")
        sys.exit(1)
        
    return report_file

def evaluate_cis_compliance(report_file):
    """Parses compliance arrays to identify specific CIS Docker violations."""
    print("🤖 Processing logs against Center for Internet Security (CIS) rules...")
    
    with open(report_file, "r") as f:
        data = json.load(f)
        
    failed_gate = False
    violation_count = 0
    
    # The JSON structure changes when using the --compliance flag
    compliance_spec = data.get("ComplianceDistribution", {})
    results = compliance_spec.get("Results", [])
    
    if not results:
        print("✅ No CIS configuration anomalies detected in the image metadata structure.")
        sys.exit(0)

    print("\n--- Detected CIS Benchmark Violations ---")
    for control in results:
        # Extract metadata corresponding to the specific CIS policy rule
        control_id = control.get("ID")      # e.g., '4.1'
        name = control.get("Name")          # e.g., 'Ensure a user for the container has been created'
        status = control.get("Status")      # e.g., 'FAIL'
        
        if status == "FAIL":
            violation_count += 1
            failed_gate = True
            
            # Fetch the actual technical reason it failed
            attributes = control.get("Attributes", [])
            print(f"❌ [CIS Control {control_id}] - {name}")
            for attr in attributes:
                print(f"   ↳ Resolution Guidance: {attr.get('Message')}")

    print("\n--- CIS Validation Summary ---")
    print(f"• Total CIS Policy Failures: {violation_count}")
    
    if failed_gate:
        print("\n❌ VERDICT: FAIL. Image breaches baseline CIS distribution specifications. Pipeline blocked.")
        sys.exit(1)
    else:
        print("\n✅ VERDICT: PASS. Image complies with corporate CIS security controls.")
        sys.exit(0)

if __name__ == "__main__":
    build_docker_image()
    report = run_trivy_cis_scan()
    evaluate_cis_compliance(report)
