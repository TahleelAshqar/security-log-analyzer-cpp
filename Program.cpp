/*
Name: Tahleel Ashqar 
ID : 212516421
This code is written in C++
*/

#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <unordered_map>
#include <cctype>

using namespace std;

// this struct represents one parsed log event:
struct ParsedEvent
{
    bool isValid = false;       // if a line is invalid or unsupported, it remains false.
    int pid = -1;
    string event;
    string path;
    string dst;
    int port = -1;
};

// stores the state of every PID while we scan the log:
struct ProcessState
{
    bool executedBash = false;
    bool sensitiveFileAlerted = false;
    bool networkAlerted = false;
};

// stores total counts of valid supported events.
struct EventCounters
{
    int exec = 0;
    int fileOpen = 0;
    int networkConnect = 0;
};

//----------------------------------
// helper func: checks if a string contains only digits:
bool isPositiveNumber(const string& s)
{
    if (s.empty())
    {
        return false;
    }

    for (char c : s)
    {
        // cast to unsigned char is the safe way to use isdigit()
        if (!isdigit(static_cast<unsigned char>(c)))
        {
            return false;
        }
    }

    return true;
}

//----------------------------------
// parses one line from the log file:
ParsedEvent parseLine(const string& line)
{
    ParsedEvent e;

    // ignore empty lines
    if (line.empty())
    {
        return e;
    }

    unordered_map<string, string> fields;       // to store fields like: pid, event, path, dst, port
    stringstream ss(line);                      // seperate line by spaces
    string part;

    // read the line part by part, split by spaces:
    while (ss >> part)
    {
        size_t equalPos = part.find('=');

        // every part must be in key=value form:
        if (equalPos == string::npos || equalPos == 0 || equalPos == part.size() - 1)
        {
            return e;
        }

        // for the key=value format
        string key = part.substr(0, equalPos);
        string value = part.substr(equalPos + 1);
        fields[key] = value;
    }

    // All supported events must contain at least pid and event.
    if (fields.find("pid") == fields.end() || fields.find("event") == fields.end())
    {
        return e;
    }

    // pid must be numeric before converting it to int
    if (!isPositiveNumber(fields["pid"]))
    {
        return e;
    }

    e.pid = stoi(fields["pid"]);
    e.event = fields["event"];

    // exec and file_open both require a path field
    if (e.event == "exec" || e.event == "file_open")
    {
        if (fields.find("path") == fields.end() || fields["path"].empty())
        {
            return e;
        }

        e.path = fields["path"];
        e.isValid = true;
    }

    // network_connect requires destination and port
    else if (e.event == "network_connect")
    {
        if (fields.find("dst") == fields.end() || fields["dst"].empty())
        {
            return e;
        }

        if (fields.find("port") == fields.end() || !isPositiveNumber(fields["port"]))
        {
            return e;
        }

        e.dst = fields["dst"];
        e.port = stoi(fields["port"]);
        e.isValid = true;
    }

    // any other event type or we're done:
    return e;
}

//----------------------------------
// processes one valid event:
void processEvent(const ParsedEvent& e, unordered_map<int, ProcessState>& processes, EventCounters& counters)
{
    // if this pid doesn't exist in the map yet, unordered_map creates a default ProcessState automatically.
    ProcessState& state = processes[e.pid];

    if (e.event == "exec")
    {
        counters.exec++;

        // We only care whether this PID executed /bin/bash at least once.
        // Once true, it stays true for the rest of that PID's events.
        if (e.path == "/bin/bash")
        {
            state.executedBash = true;
        }
    }

    // RULE 1:
    else if (e.event == "file_open")
    {
        counters.fileOpen++;

        if (state.executedBash && e.path == "/etc/shadow" && !state.sensitiveFileAlerted)
        {
            cout << "ALERT pid=" << e.pid << " rule=shell_sensitive_file_access\n\n";
            state.sensitiveFileAlerted = true;
        }
    }

    //RULE 2:
    else if (e.event == "network_connect")
    {
        counters.networkConnect++;

        if (state.executedBash && !state.networkAlerted)
        {
            cout << "ALERT pid=" << e.pid << " rule=shell_network_activity\n";
            state.networkAlerted = true;
        }
    }
}

int main()
{
    const string filename = "log3.txt";
    ifstream file(filename);

    if (!file.is_open())
    {
        cerr << "Error: could not open file " << filename << '\n';
        return 1;
    }

    unordered_map<int, ProcessState> processes;     // maps each PID to its tracked state while scanning the file:
    EventCounters counters;                         // total counts of valid supported events
    string line;

    while (getline(file, line))
    {
        ParsedEvent e = parseLine(line);
        if (!e.isValid) // Ignore malformed lines and unsupported event types
        {
            continue;
        }

        processEvent(e, processes, counters);
    }

    // Final summary: count only valid supported events that were processed:
    cout << "exec: " << counters.exec << '\n';
    cout << "file_open: " << counters.fileOpen << '\n';
    cout << "network_connect: " << counters.networkConnect << '\n';

    return 0;
}
