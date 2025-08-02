#!/usr/bin/env python3
"""
ICMP Network Monitor Startup Script
This script helps set up and run the ICMP Network Monitor with proper error handling
"""

import os
import sys
import subprocess
import platform

def check_python_version():
    """Check if Python version is compatible"""
    if sys.version_info < (3, 7):
        print("ERROR: Python 3.7 or higher is required")
        print(f"Current version: {sys.version}")
        return False
    return True

def check_admin_privileges():
    """Check if running with admin privileges (required for packet capture)"""
    if platform.system() == "Windows":
        import ctypes
        try:
            is_admin = ctypes.windll.shell32.IsUserAnAdmin()
            return is_admin
        except:
            return False
    else:
        return os.geteuid() == 0

def install_requirements():
    """Install required packages"""
    print("Installing required packages...")
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"])
        print("✓ All packages installed successfully")
        return True
    except subprocess.CalledProcessError as e:
        print(f"✗ Error installing packages: {e}")
        return False

def check_npcap_windows():
    """Check if Npcap is installed on Windows"""
    if platform.system() == "Windows":
        import winreg
        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Npcap")
            winreg.CloseKey(key)
            return True
        except:
            return False
    return True

def main():
    """Main startup function"""
    print("=" * 50)
    print("ICMP Network Monitor Startup")
    print("=" * 50)
    
    # Check Python version
    if not check_python_version():
        sys.exit(1)
    
    # Check admin privileges
    if not check_admin_privileges():
        print("WARNING: Not running with administrator privileges")
        print("Packet capture may not work properly")
        if platform.system() == "Windows":
            print("Please run as Administrator")
        else:
            print("Please run with sudo")
        
        response = input("Continue anyway? (y/n): ").lower()
        if response != 'y':
            sys.exit(1)
    
    # Check Npcap on Windows
    if platform.system() == "Windows" and not check_npcap_windows():
        print("WARNING: Npcap not detected")
        print("Please install Npcap from: https://nmap.org/npcap/")
        print("Make sure to check 'WinPcap API-compatible Mode' during installation")
        
        response = input("Continue anyway? (y/n): ").lower()
        if response != 'y':
            sys.exit(1)
    
    # Install requirements if requirements.txt exists
    if os.path.exists("requirements.txt"):
        if not install_requirements():
            sys.exit(1)
    
    # Check if main app file exists
    if not os.path.exists("app.py"):
        print("ERROR: app.py not found")
        print("Please make sure you have saved the main application code as 'app.py'")
        sys.exit(1)
    
    # Check if templates directory exists
    if not os.path.exists("templates"):
        print("ERROR: templates directory not found")
        print("Please create 'templates' directory and save dashboard.html inside it")
        sys.exit(1)
    
    if not os.path.exists("templates/dashboard.html"):
        print("ERROR: templates/dashboard.html not found")
        print("Please save the HTML dashboard code as 'templates/dashboard.html'")
        sys.exit(1)
    
    print("✓ All checks passed")
    print("Starting ICMP Network Monitor...")
    print("Dashboard will be available at: http://localhost:5000")
    print("Press Ctrl+C to stop")
    print("-" * 50)
    
    # Import and run the application
    try:
        from app import ICMPNetworkMonitor
        monitor = ICMPNetworkMonitor()
        monitor.run(host='0.0.0.0', port=5000, debug=False)
    except ImportError as e:
        print(f"ERROR: Failed to import application: {e}")
        print("Please check that all required packages are installed")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nShutting down...")
        sys.exit(0)
    except Exception as e:
        print(f"ERROR: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()