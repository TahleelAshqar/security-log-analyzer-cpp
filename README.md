# security-log-analyzer-cpp
C++ program that parses runtime event logs, validates events, tracks process behavior by PID, and detects suspicious shell activity.

# Security Log Analyzer in C++

This project is a C++ runtime event log analyzer developed as an engineering intern home assignment.

The program reads a log file line by line, parses runtime events, validates the required fields, tracks process behavior by PID, and detects suspicious shell activity based on predefined security rules.

## Project Overview

The goal of this project is to analyze runtime events and identify suspicious behavior related to shell execution.

Each log line represents an event performed by a process.  
The program supports three event types:

- `exec`
- `file_open`
- `network_connect`

Unsupported or invalid events are ignored safely without stopping the program.

## Detection Rules

The program detects the following suspicious behaviors for the same process ID:

### 1. Sensitive File Access

If a process executes:

```text
/bin/bash

and later opens:
/etc/shadow

The program prints:
ALERT pid=<pid> rule=shell_sensitive_file_access

### 2. Network Activity from Shell

If a process executes:
/bin/bash

and later performs a network_connect event, the program prints:
ALERT pid=<pid> rule=shell_network_activity
Each rule is triggered at most once per PID.

### Input Format
Each log line contains fields in key=value format, for example:
time=12:00:05 pid=202 event=exec path=/bin/bash
time=12:00:07 pid=202 event=network_connect dst=1.1.1.1 port=443

vent Validation

The program validates events before processing them.

Required fields:
exec
pid
event
path

file_open
pid
event
path

network_connect
pid
event
dst
port

Process State Tracking

The program keeps track of each process by PID using an unordered_map.

For each PID, the program stores:

Whether the process executed /bin/bash
Whether the sensitive file access alert was already printed
Whether the network activity alert was already printed

This allows the program to detect event sequences even when events from different processes are interleaved.

Event Counters

At the end of execution, the program prints the number of valid events processed for each supported type:
exec: <count>
file_open: <count>
network_connect: <count>

Build: g++ -std=c++17 Program.cpp -o LogAnalyzer
Run: ./LogAnalyzer

Technologies Used
C++
STL
File handling
String parsing
unordered_map
Process state tracking
