NETWORK INTRUSION DETECTION SYSTEM - JAVA MINI PROJECT

Requirements
------------
- JDK 21 (JDK 17 or newer should also work)
- Visual Studio Code
- Extension Pack for Java (recommended)

Project files
-------------
Main.java       Java Swing application
traffic.csv     Sample network traffic records

Run in VS Code
--------------
1. Extract this ZIP file.
2. Open the extracted NetworkIntrusionDetection folder in VS Code.
3. Make sure Java is installed. In the VS Code terminal, run:
       java -version
       javac -version
4. Compile:
       javac Main.java
5. Run:
       java Main
6. Click "Load sample data" if the sample records are not already displayed.
7. Use "Load CSV" to select another CSV file.
8. Use "Export alerts" to save detected alerts to a text file.

CSV format
----------
timestamp,source_ip,destination_ip,destination_port,protocol,status

Example:
2026-11-27 09:00:01,192.168.1.10,192.168.1.20,80,TCP,SUCCESS

Detection rules in this educational prototype
-----------------------------------------------
- A source IP contacting 4 or more different destination ports is
  flagged as "Possible port scan".
- A source IP with 3 or more FAILED/BLOCKED records is flagged as
  "Repeated failed connections".
- Other FAILED/BLOCKED records are flagged as "Failed connection".

Important limitations
---------------------
This is an educational CSV-based demonstration. It does not capture live
network packets, block attackers, or prove that a host is malicious.
Alerts are heuristic indicators and may include false positives.
Use only network data you are authorized to analyze.
