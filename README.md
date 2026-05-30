# ARP WATCH-DOG

![Version](https://img.shields.io/badge/Version-1.0-blue)
![License](https://img.shields.io/badge/License-MIT-green)
[![Platform](https://img.shields.io/badge/Platform-Linux-lightgrey?logo=linux)](https://www.linux.org/)
[![C](https://img.shields.io/badge/-blue?logo=c)](https://www.c-language.org/)
[![GCC](https://custom-icon-badges.demolab.com/badge/gcc-v15.2.0-blue.svg?logo=gcc&logoColor=white)](https://gcc.gnu.org/)
[![GitHub](https://img.shields.io/badge/Github-sankeedhan-white?logo=github)](https://github.com/sankeedhan/)



A lightweight network security tool designed to detect and alert on ARP spoofing attacks in real-time. This tool monitors ARP traffic on your network interface and identifies suspicious patterns that may indicate Man-in-the-Middle (MitM) attacks.


## 🎯 Features

- **Real-time ARP Monitoring**: Captures and analyzes ARP packets in real-time.
- **Multiple Detection Methods**:
  - IP-MAC binding changes (classic ARP spoofing)
  - Single MAC claiming multiple IPs
  - ARP flood detection
- **Desktop Notifications**: Instant alerts via notify-send when attacks are detected.
- **Syslog Integration**: Logs security events to system logs.
- **ARP Cache Tracking**: Maintains internal cache to track legitimate IP-MAC mappings.
- **Promiscuous Mode**: Monitors all network traffic to detect attacks against other devices.

## System Requirements
- Linux-based operating system (Ubuntu, Debian, Fedora, etc.)
- Root/sudo access (required for packet capture)
- Network interface in promiscuous mode support

### Dependencies

**Required packages:**
```bash
# Debian/Ubuntu
$ sudo apt-get install libpcap-dev libnotify-bin build-essential

# Fedora/RHEL
$ sudo dnf install libpcap-devel libnotify gcc make

# Arch Linux
$ sudo pacman -S libpcap libnotify base-devel
```

**Libraries:**
- `libpcap` - Packet capture library
- `libnotify` - Desktop notification support
- Standard C library with POSIX support

## 🚀 Installation

### Clone the Repository
```bash
$ git clone https://git.selfmade.ninja/sankeedhan/arp-watch-dog
$ cd arp-watch-dog
```

### Build from Source
```bash
$ make
```

### Install System-wide (Optional)
```bash
$ sudo make install
```

This installs the binary to `/usr/local/bin/arpwatchdog`

## 📖 Usage

### Basic Usage

**List available network interfaces:**
```bash
$ sudo ./bin/arpwatchdog -l
```

**Monitor a specific interface:**
```bash
$ sudo ./bin/arpwatchdog -i eth0
```

**Replace `eth0` with your network interface** (common options: `eth0`, `wlan0`, `enp0s3`, `wlp2s0`)

### Command-line Options

```
Usage: arpwatchdog -i <interface>

Options:
  -h, --help       Show help message and exit
  -v, --version    Show version number and exit
  -l, --lookup     List available network interfaces
  -i, --interface  Specify the network interface to monitor
```

## Network Interface Configuration

By default, **ARP Watch Dog** monitors the network interface specified in the systemd service file.

To change the monitored interface, edit the service file:

```bash
$ sudo nano /etc/systemd/system/arpwatchdog.service
```

Locate the `ExecStart` directive and update the interface name:

```ini
ExecStart=/usr/local/bin/arpwatchdog -i eth0
```

Replace `eth0` with the desired network interface (for example: `wlan0`, `enp0s3`, `ens33`, or `wlp2s0`).

To list available network interfaces on your system:

```bash
$ sudo arpwatchdog -l
```

After modifying the service file, reload the systemd configuration and restart the service:

```bash
sudo systemctl daemon-reload
sudo systemctl restart arpwatchdog
```

Verify that the service is running correctly:

```bash
sudo systemctl status arpwatchdog
```

View live logs:

```bash
sudo journalctl -u arpwatchdog -f
```


## 🐛 Troubleshooting

### Common Issues

**"Permission denied" error:**
```bash
# Run with sudo
$ sudo ./bin/arpwatchdog -i eth0
```

**"Couldn't open device" error:**
```bash
# Check interface name
$ sudo ./bin/arpwatchdog -l

# Verify interface is up
$ sudo ip link set eth0 up
```

**"Missing Dependencies: libnotify-bin":**
```bash
sudo apt install libnotify-bin
```

**No notifications appearing:**
```bash
# Test notify-send manually
$ notify-send "Test" "Notification test"

# Check DISPLAY variable
$ echo $DISPLAY

# Run from graphical terminal, not SSH
```

**Build errors:**
```bash
# Clean and rebuild
$ make clean
$ make

# Check if dependencies are installed
$ dpkg -l | grep libpcap-dev
```

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## Author

**sankeedhan**
- GitHub : [@sankeedhan](https://github.com/sankeedhan)
- Selfmade.ninja : [@sankeedhan](https://git.selfmade.ninja/sankeedhan)
- Email : sankeedhan@gmail.com

## Support

For questions, issues, or support:
- Email : sankeedhan@gmail.com


---

**Made with ❤️ for network security.**

*Star ⭐ this repository if you found it helpful!*