import socket
import threading
from queue import Queue
import csv
from datetime import datetime
import os

# ----- SETTINGS ----- #
MAX_THREADS = 100
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3389]
TIMEOUT = 2
SUBDOMAINS_DIR = "subdomains"
PORTS_OUTPUT_DIR = "ports_scanned"

# ----- LOAD IPs FROM DOMAIN CSV FILE ----- #
def load_ips_from_csv(file_path):
    ips = set()
    try:
        with open(file_path, newline='') as f:
            reader = csv.DictReader(f)
            if reader.fieldnames:
                reader.fieldnames = [h.strip() for h in reader.fieldnames]
            else:
                return []
            for row in reader:
                ip = row.get('IP') or row.get('ip')
                if ip and ip.strip() and ip.strip().lower() != "unresolved":
                    ips.add(ip.strip())
    except FileNotFoundError:
        print(f"[!] File not found: {file_path}")
    except Exception as e:
        print(f"[!] Error reading {file_path}: {e}")
    return list(ips)

# ----- PORT SCANNER ----- #
def scan_port(ip, port, results, lock):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(TIMEOUT)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            result = s.connect_ex((ip, port))
            if result == 0:
                with lock:
                    results.append((ip, port, 'open'))
    except Exception:
        pass

# ----- THREAD WORKER ----- #
def worker(ip, port_queue, results, lock):
    while True:
        try:
            port = port_queue.get_nowait()
        except Exception:
            break
        try:
            scan_port(ip, port, results, lock)
        finally:
            port_queue.task_done()

# ----- MAIN SCANNER FUNCTION ----- #
def scan_ip(ip, ports):
    print(f"[*] Scanning {ip}...")
    results = []
    results_lock = threading.Lock()
    port_queue = Queue()

    for port in ports:
        port_queue.put(port)

    threads = []
    for _ in range(min(MAX_THREADS, len(ports))):
        t = threading.Thread(target=worker, args=(ip, port_queue, results, results_lock))
        t.daemon = True
        t.start()
        threads.append(t)

    port_queue.join()

    for t in threads:
        t.join(timeout=0.1)

    return results

# ----- SAVE TO CSV ----- #
def save_results(results, filename):
    try:
        with open(filename, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['IP', 'Port', 'Status'])
            for row in results:
                writer.writerow(row)
    except Exception as e:
        print(f"[!] Failed to save results to {filename}: {e}")

# ----- RUNNER FOR MULTIPLE DOMAIN FILES ----- #
def main():
    if not os.path.isdir(SUBDOMAINS_DIR):
        print(f"[!] Subdomains directory '{SUBDOMAINS_DIR}' not found.")
        return

    os.makedirs(PORTS_OUTPUT_DIR, exist_ok=True)

    start_time = datetime.now()
    
    for filename in os.listdir(SUBDOMAINS_DIR):
        if not filename.endswith("_subdomains.csv"):
            continue

        domain_name = filename.replace("_subdomains.csv", "")
        input_path = os.path.join(SUBDOMAINS_DIR, filename)
        output_path = os.path.join(PORTS_OUTPUT_DIR, f"{domain_name}_ports.csv")
        
        ip_list = load_ips_from_csv(input_path)
        all_results = []
        
        for ip in ip_list:
            results = scan_ip(ip, COMMON_PORTS)
            all_results.extend(results)
        
        save_results(all_results, output_path)
        print(f"\033[92m[✓]\033[0m Scanned {domain_name}. Results saved to '{output_path}'")

    duration = datetime.now() - start_time
    print(f"\n\033[92m[✓]\033[0m All scans complete. Total Duration: {duration}")

if __name__ == "__main__":
    main()

