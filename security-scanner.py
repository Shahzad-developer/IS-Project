import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
import socket
import ssl
import threading
import time
from datetime import datetime
import json
from urllib.parse import urljoin, urlparse
import http.client
import re

class WebSecurityScannerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Website Security Scanner - IS Project")
        self.root.geometry("900x700")
        self.root.configure(bg='#2c3e50')
        
        # Variables
        self.target_url = tk.StringVar()
        self.scan_running = False
        self.results = {}
        
        self.setup_gui()
        
    def setup_gui(self):
        title_frame = tk.Frame(self.root, bg='#34495e', pady=10)
        title_frame.pack(fill='x')
        
        title_label = tk.Label(title_frame, text="🔐 Website Security Scanner", 
                              font=('Arial', 18, 'bold'), fg='white', bg='#34495e')
        title_label.pack()
        
        subtitle_label = tk.Label(title_frame, text="Information Security Project - Muhammad Shahzad", 
                                 font=('Arial', 10), fg='#bdc3c7', bg='#34495e')
        subtitle_label.pack()
        
        # Input Frame
        input_frame = tk.Frame(self.root, bg='#2c3e50', pady=10)
        input_frame.pack(fill='x', padx=20)
        
        tk.Label(input_frame, text="Target URL:", font=('Arial', 12, 'bold'), 
                fg='white', bg='#2c3e50').pack(anchor='w')
        
        url_frame = tk.Frame(input_frame, bg='#2c3e50')
        url_frame.pack(fill='x', pady=5)
        
        self.url_entry = tk.Entry(url_frame, textvariable=self.target_url, 
                                 font=('Arial', 11), width=60)
        self.url_entry.pack(side='left', fill='x', expand=True)
        
        self.scan_button = tk.Button(url_frame, text="🚀 Start Scan", 
                                    command=self.start_scan, bg='#3498db', 
                                    fg='white', font=('Arial', 10, 'bold'),
                                    relief='flat', padx=20)
        self.scan_button.pack(side='right', padx=(10, 0))
        
        # Progress Frame
        progress_frame = tk.Frame(self.root, bg='#2c3e50', pady=5)
        progress_frame.pack(fill='x', padx=20)
        
        self.progress_var = tk.StringVar(value="Ready to scan...")
        self.progress_label = tk.Label(progress_frame, textvariable=self.progress_var,
                                      font=('Arial', 10), fg='#ecf0f1', bg='#2c3e50')
        self.progress_label.pack(anchor='w')
        
        self.progress_bar = ttk.Progressbar(progress_frame, mode='indeterminate')
        self.progress_bar.pack(fill='x', pady=5)
        
        # Results Notebook
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill='both', expand=True, padx=20, pady=(10, 20))
        
        # Overview Tab
        self.overview_frame = tk.Frame(self.notebook, bg='white')
        self.notebook.add(self.overview_frame, text="📊 Overview")
        
        self.overview_text = scrolledtext.ScrolledText(self.overview_frame, 
                                                      font=('Consolas', 10),
                                                      bg='#ecf0f1', fg='#2c3e50')
        self.overview_text.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Port Scan Tab
        self.ports_frame = tk.Frame(self.notebook, bg='white')
        self.notebook.add(self.ports_frame, text="🔍 Port Scan")
        
        self.ports_text = scrolledtext.ScrolledText(self.ports_frame, 
                                                   font=('Consolas', 10),
                                                   bg='#ecf0f1', fg='#2c3e50')
        self.ports_text.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Security Headers Tab
        self.headers_frame = tk.Frame(self.notebook, bg='white')
        self.notebook.add(self.headers_frame, text="🛡️ Security Headers")
        
        self.headers_text = scrolledtext.ScrolledText(self.headers_frame, 
                                                     font=('Consolas', 10),
                                                     bg='#ecf0f1', fg='#2c3e50')
        self.headers_text.pack(fill='both', expand=True, padx=10, pady=10)
        
        # SSL/TLS Tab
        self.ssl_frame = tk.Frame(self.notebook, bg='white')
        self.notebook.add(self.ssl_frame, text="🔒 SSL/TLS Info")
        
        self.ssl_text = scrolledtext.ScrolledText(self.ssl_frame, 
                                                 font=('Consolas', 10),
                                                 bg='#ecf0f1', fg='#2c3e50')
        self.ssl_text.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Vulnerabilities Tab
        self.vulns_frame = tk.Frame(self.notebook, bg='white')
        self.notebook.add(self.vulns_frame, text="⚠️ Vulnerabilities")
        
        self.vulns_text = scrolledtext.ScrolledText(self.vulns_frame, 
                                                   font=('Consolas', 10),
                                                   bg='#ecf0f1', fg='#2c3e50')
        self.vulns_text.pack(fill='both', expand=True, padx=10, pady=10)
        
        # Bottom Frame with Save Button
        bottom_frame = tk.Frame(self.root, bg='#2c3e50', pady=10)
        bottom_frame.pack(fill='x', padx=20)
        
        self.save_button = tk.Button(bottom_frame, text="💾 Save Report", 
                                    command=self.save_report, bg='#27ae60', 
                                    fg='white', font=('Arial', 10, 'bold'),
                                    relief='flat', padx=20, state='disabled')
        self.save_button.pack(side='right')
        
    def log_to_tab(self, tab_widget, message, color=None):
        """Add message to specific tab"""
        tab_widget.config(state='normal')
        if color:
            tab_widget.tag_config(color, foreground=color)
            tab_widget.insert('end', message + '\n', color)
        else:
            tab_widget.insert('end', message + '\n')
        tab_widget.see('end')
        tab_widget.config(state='disabled')
        self.root.update()
        
    def update_progress(self, message):
        """Update progress label"""
        self.progress_var.set(message)
        self.root.update()
        
    def start_scan(self):
        """Start the security scan in a separate thread"""
        if self.scan_running:
            return
            
        url = self.target_url.get().strip()
        if not url:
            messagebox.showerror("Error", "Please enter a target URL")
            return
            
        # Add protocol if missing
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
            self.target_url.set(url)
        
        # Clear previous results
        for widget in [self.overview_text, self.ports_text, 
                      self.headers_text, self.ssl_text, self.vulns_text]:
            widget.config(state='normal')
            widget.delete('1.0', 'end')
            widget.config(state='disabled')
        
        # Start scan
        self.scan_running = True
        self.scan_button.config(state='disabled', text="Scanning...")
        self.progress_bar.start()
        self.save_button.config(state='disabled')
        
        # Run scan in separate thread
        scan_thread = threading.Thread(target=self.run_security_scan, args=(url,))
        scan_thread.daemon = True
        scan_thread.start()
        
    def run_security_scan(self, url):
        """Run the complete security scan"""
        try:
            parsed_url = urlparse(url)
            host = parsed_url.hostname
            port = parsed_url.port or (443 if parsed_url.scheme == 'https' else 80)
            
            self.results = {
                'target': url,
                'host': host,
                'timestamp': datetime.now().isoformat(),
                'ports': {},
                'security_headers': {},
                'ssl_info': {},
                'vulnerabilities': [],
                'scan_summary': {}
            }
            
            # Overview
            self.log_to_tab(self.overview_text, "="*60)
            self.log_to_tab(self.overview_text, "🔐 WEBSITE SECURITY SCAN REPORT", '#2c3e50')
            self.log_to_tab(self.overview_text, "="*60)
            self.log_to_tab(self.overview_text, f"Target URL: {url}")
            self.log_to_tab(self.overview_text, f"Host: {host}")
            self.log_to_tab(self.overview_text, f"Scan Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            self.log_to_tab(self.overview_text, "="*60)
            
            # 1. Port Scan
            self.update_progress("🔍 Scanning ports...")
            self.port_scan(host)
            
            # 2. Security Headers
            self.update_progress("🛡️ Checking security headers...")
            self.check_security_headers(url)
            
            # 3. SSL Certificate
            if parsed_url.scheme == 'https':
                self.update_progress("🔒 Analyzing SSL certificate...")
                self.check_ssl_certificate(host)
            
            # 4. Vulnerability Checks
            self.update_progress("⚠️ Checking for vulnerabilities...")
            self.check_vulnerabilities(url, host)
            
            # Generate summary
            self.generate_summary()
            
        except Exception as e:
            self.log_to_tab(self.overview_text, f"❌ Scan failed: {str(e)}", 'red')
        finally:
            self.scan_complete()
            
    def port_scan(self, host):
        """Scan common ports"""
        common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 8080, 8443, 3389]
        open_ports = []
        
        self.log_to_tab(self.ports_text, "🔍 PORT SCAN RESULTS")
        self.log_to_tab(self.ports_text, "="*40)
        self.log_to_tab(self.ports_text, f"Scanning {len(common_ports)} common ports...")
        self.log_to_tab(self.ports_text, "")
        
        for port in common_ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((host, port))
                if result == 0:
                    open_ports.append(port)
                    service = self.get_service_name(port)
                    self.log_to_tab(self.ports_text, f"✅ Port {port:5d} - OPEN  ({service})", 'green')
                else:
                    self.log_to_tab(self.ports_text, f"❌ Port {port:5d} - CLOSED")
                sock.close()
            except Exception:
                self.log_to_tab(self.ports_text, f"❓ Port {port:5d} - ERROR")
        
        self.log_to_tab(self.ports_text, "")
        self.log_to_tab(self.ports_text, f"📊 SUMMARY: {len(open_ports)} open ports found")
        
        self.results['ports'] = {
            'open_ports': open_ports,
            'total_scanned': len(common_ports)
        }
        
    def get_service_name(self, port):
        """Get service name for port"""
        services = {
            21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
            53: 'DNS', 80: 'HTTP', 110: 'POP3', 143: 'IMAP',
            443: 'HTTPS', 993: 'IMAPS', 995: 'POP3S',
            8080: 'HTTP-Alt', 8443: 'HTTPS-Alt', 3389: 'RDP'
        }
        return services.get(port, 'Unknown')
        
    def check_security_headers(self, url):
        """Check security headers"""
        self.log_to_tab(self.headers_text, "🛡️ SECURITY HEADERS ANALYSIS")
        self.log_to_tab(self.headers_text, "="*50)
        
        important_headers = [
            'X-Frame-Options',
            'X-XSS-Protection', 
            'X-Content-Type-Options',
            'Strict-Transport-Security',
            'Content-Security-Policy',
            'Referrer-Policy',
            'Permissions-Policy'
        ]
        
        try:
            # Manual HTTP request to avoid external dependencies
            parsed = urlparse(url)
            host = parsed.hostname
            port = parsed.port or (443 if parsed.scheme == 'https' else 80)
            path = parsed.path or '/'
            
            if parsed.scheme == 'https':
                conn = http.client.HTTPSConnection(host, port, timeout=10)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=10)
                
            conn.request('GET', path)
            response = conn.getresponse()
            headers = dict(response.getheaders())
            
            self.log_to_tab(self.headers_text, f"HTTP Status: {response.status} {response.reason}")
            self.log_to_tab(self.headers_text, "")
            
            headers_found = 0
            for header in important_headers:
                value = headers.get(header) or headers.get(header.lower())
                if value:
                    headers_found += 1
                    self.log_to_tab(self.headers_text, f"✅ {header}: {value}", 'green')
                else:
                    self.log_to_tab(self.headers_text, f"❌ {header}: Not Set", 'red')
                self.results['security_headers'][header] = value or 'Not Set'
            
            self.log_to_tab(self.headers_text, "")
            self.log_to_tab(self.headers_text, f"📊 SUMMARY: {headers_found}/{len(important_headers)} headers set")
            
            conn.close()
            
        except Exception as e:
            self.log_to_tab(self.headers_text, f"❌ Error checking headers: {str(e)}", 'red')
            
    def check_ssl_certificate(self, host):
        """Check SSL certificate"""
        self.log_to_tab(self.ssl_text, "🔒 SSL/TLS CERTIFICATE ANALYSIS")
        self.log_to_tab(self.ssl_text, "="*50)
        
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((host, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    
                    self.log_to_tab(self.ssl_text, f"Subject: {dict(x[0] for x in cert['subject'])}")
                    self.log_to_tab(self.ssl_text, f"Issuer: {dict(x[0] for x in cert['issuer'])}")
                    self.log_to_tab(self.ssl_text, f"Version: {cert['version']}")
                    self.log_to_tab(self.ssl_text, f"Serial Number: {cert['serialNumber']}")
                    self.log_to_tab(self.ssl_text, f"Not Before: {cert['notBefore']}")
                    self.log_to_tab(self.ssl_text, f"Not After: {cert['notAfter']}")
                    
                    # Check if certificate is expired
                    not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    if not_after < datetime.now():
                        self.log_to_tab(self.ssl_text, "⚠️ Certificate is EXPIRED!", 'red')
                    else:
                        days_left = (not_after - datetime.now()).days
                        self.log_to_tab(self.ssl_text, f"✅ Certificate valid for {days_left} more days", 'green')
                    
                    self.results['ssl_info'] = {
                        'subject': dict(x[0] for x in cert['subject']),
                        'issuer': dict(x[0] for x in cert['issuer']),
                        'version': cert['version'],
                        'not_after': cert['notAfter'],
                        'days_remaining': days_left if 'days_left' in locals() else None
                    }
                    
        except Exception as e:
            self.log_to_tab(self.ssl_text, f"❌ Error checking SSL: {str(e)}", 'red')
            
    def check_vulnerabilities(self, url, host):
        """Check for common vulnerabilities"""
        self.log_to_tab(self.vulns_text, "⚠️ VULNERABILITY ASSESSMENT")
        self.log_to_tab(self.vulns_text, "="*50)
        
        vulnerabilities = []
        
        # Check server header disclosure
        try:
            parsed = urlparse(url)
            if parsed.scheme == 'https':
                conn = http.client.HTTPSConnection(host, timeout=10)
            else:
                conn = http.client.HTTPConnection(host, timeout=10)
                
            conn.request('HEAD', '/')
            response = conn.getresponse()
            headers = dict(response.getheaders())
            
            server_header = headers.get('Server') or headers.get('server')
            if server_header:
                self.log_to_tab(self.vulns_text, f"ℹ️ Server Header Exposed: {server_header}", 'orange')
                vulnerabilities.append({
                    'type': 'Information Disclosure',
                    'description': f'Server header exposed: {server_header}',
                    'severity': 'Low'
                })
            
            conn.close()
            
        except Exception:
            pass
        
        # Check for sensitive files
        sensitive_paths = ['/robots.txt', '/admin', '/login', '/.git', '/config.php', '/wp-config.php']
        
        self.log_to_tab(self.vulns_text, "\n🔍 Checking for sensitive files:")
        
        for path in sensitive_paths:
            try:
                parsed = urlparse(url)
                if parsed.scheme == 'https':
                    conn = http.client.HTTPSConnection(host, timeout=5)
                else:
                    conn = http.client.HTTPConnection(host, timeout=5)
                    
                conn.request('GET', path)
                response = conn.getresponse()
                
                if response.status == 200:
                    self.log_to_tab(self.vulns_text, f"  ⚠️ Found: {path}", 'red')
                    vulnerabilities.append({
                        'type': 'Sensitive File Exposure',
                        'description': f'Accessible file: {path}',
                        'severity': 'Medium'
                    })
                elif response.status == 403:
                    self.log_to_tab(self.vulns_text, f"  🔒 Forbidden: {path}", 'orange')
                else:
                    self.log_to_tab(self.vulns_text, f"  ✅ Not Found: {path}", 'green')
                    
                conn.close()
                
            except Exception:
                self.log_to_tab(self.vulns_text, f"  ❓ Error checking: {path}")
        
        self.results['vulnerabilities'] = vulnerabilities
        
        self.log_to_tab(self.vulns_text, f"\n📊 SUMMARY: {len(vulnerabilities)} potential issues found")
        
    def generate_summary(self):
        """Generate scan summary"""
        open_ports = len(self.results['ports'].get('open_ports', []))
        headers_set = sum(1 for v in self.results['security_headers'].values() if v != 'Not Set')
        total_headers = len(self.results['security_headers'])
        vulnerabilities = len(self.results['vulnerabilities'])
        
        self.log_to_tab(self.overview_text, "\n📋 SCAN SUMMARY")
        self.log_to_tab(self.overview_text, "-" * 30)
        self.log_to_tab(self.overview_text, f"Open Ports: {open_ports}")
        self.log_to_tab(self.overview_text, f"Security Headers: {headers_set}/{total_headers}")
        self.log_to_tab(self.overview_text, f"Vulnerabilities: {vulnerabilities}")
        
        if self.results.get('ssl_info'):
            self.log_to_tab(self.overview_text, "SSL Certificate: ✅ Present")
        
        # Security score (basic calculation)
        score = 100
        score -= (5 - min(headers_set, 5)) * 10  # Headers weight
        score -= vulnerabilities * 15  # Vulnerability weight
        score = max(0, score)
        
        self.log_to_tab(self.overview_text, f"\n🎯 Security Score: {score}/100")
        
        if score >= 80:
            self.log_to_tab(self.overview_text, "Overall Assessment: Good Security Posture ✅", 'green')
        elif score >= 60:
            self.log_to_tab(self.overview_text, "Overall Assessment: Moderate Security ⚠️", 'orange')
        else:
            self.log_to_tab(self.overview_text, "Overall Assessment: Security Needs Improvement ❌", 'red')
            
        self.results['scan_summary'] = {
            'open_ports': open_ports,
            'headers_set': f"{headers_set}/{total_headers}",
            'vulnerabilities': vulnerabilities,
            'security_score': score
        }
        
    def scan_complete(self):
        """Handle scan completion"""
        self.scan_running = False
        self.scan_button.config(state='normal', text="🚀 Start Scan")
        self.progress_bar.stop()
        self.update_progress("✅ Scan completed successfully!")
        self.save_button.config(state='normal')
        
    def save_report(self):
        """Save scan report to JSON file"""
        if not self.results:
            messagebox.showwarning("Warning", "No scan results to save")
            return
            
        filename = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            title="Save Security Report"
        )
        
        if filename:
            try:
                with open(filename, 'w') as f:
                    json.dump(self.results, f, indent=2)
                messagebox.showinfo("Success", f"Report saved successfully to:\n{filename}")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to save report:\n{str(e)}")

def main():
    """Main function to run the GUI application"""
    root = tk.Tk()
    app = WebSecurityScannerGUI(root)
    
    # Center the window
    root.update_idletasks()
    x = (root.winfo_screenwidth() - root.winfo_width()) // 2
    y = (root.winfo_screenheight() - root.winfo_height()) // 2
    root.geometry(f"+{x}+{y}")
    
    root.mainloop()

if __name__ == "__main__":
    main()