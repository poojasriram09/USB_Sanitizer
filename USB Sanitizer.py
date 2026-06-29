import os
import hashlib
import requests

API_KEY = '04c6ac941f4b28c8f3d6bb722fe675b009f0345d9147bcf650ec72954fbdce81'
URL = 'https://www.virustotal.com/vtapi/v2/file/report'

def get_usb_path():
    """Prompt the user to enter the USB drive path."""
    return input("Please enter the path of the USB drive (e.g., D://): ").strip()

def is_usb_inserted(usb_path):
    """Check if the USB drive is inserted."""
    return os.path.exists(usb_path) and os.path.ismount(usb_path)

def sha256_hash(virus_file):
    sha256 = hashlib.sha256()
    try:
        with open(virus_file, 'rb') as f:
            while True:
                data = f.read(65536)
                if not data:
                    break
                sha256.update(data)
    except (OSError, IOError) as e:
        print(f"Unable to access the file {virus_file}: {e}")
    return sha256.hexdigest()

def query_virustotal(hash):
    params = {'apikey': API_KEY, 'resource': hash}
    try:
        response = requests.get(URL, params=params)
        if response.status_code == 204:
            print(f"The file hash {hash} has not been analyzed.")
            return None
        elif response.status_code == 200:
            return response.json()
        else:
            print(f"Error in hash: {response.status_code} - {response.text}")
            return None
    except requests.exceptions.RequestException as e:
        print(f"Request Exception: {e}")
    return None

def malicious(virus_file):
    hash = sha256_hash(virus_file)
    report = query_virustotal(hash)
    if report and 'positives' in report and report['positives'] > 0:
        return True
    return False

def delete_file(virus_file):
    confirm = input(f"Do you want to delete {virus_file}? (yes/no): ").strip().lower()
    if confirm == 'yes':
        try:
            os.remove(virus_file)
            print(f"Deleted {virus_file}")
        except (OSError, IOError) as e:
            print(f"Error deleting {virus_file}: {e}")
    else:
        print(f"Skipped deletion of: {virus_file}")

def scan_usb(usb):
    if not is_usb_inserted(usb):
        print(f"USB drive {usb} is not inserted.")
        return

    print(f"Scanning {usb}...")
    malicious_files_found = False
    try:
        for root, dirs, files in os.walk(usb):
            for file in files:
                virus_file = os.path.join(root, file)
                if malicious(virus_file):
                    malicious_files_found = True
                    print(f"MALICIOUS file found: {virus_file}")
                    delete_file(virus_file)
        if not malicious_files_found:
            print("No malicious files found.")
        else:
            print("Scan complete")
    except Exception as e:
        print(f"An error occurred: {e}")

def main():
    usb_path = get_usb_path()
    scan_usb(usb_path)

if __name__ == "__main__":
    main()
