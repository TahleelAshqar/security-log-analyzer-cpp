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
