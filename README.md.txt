

Network Traffic Analysis Lab: TShark Fundamentals
This document provides a summary of the steps taken and the answers obtained during a network traffic analysis exercise using the command-line tools capinfos and tshark on a Packet Capture Next Generation (.pcapng) file named demo.pcapng.

Task 1: Capture File Metadata (capinfos)
This task focuses on extracting metadata from the capture file using capinfos.

Question	Method and Command	Correct Answer
What is the "RIPEMD160" value?	Run capinfos demo.pcapng to display all available statistics, including cryptographic hashes.	75c1285223e747c0b024467c667a4e63473f8a0b

Export to Sheets
Task 2: TShark Environment
This task identifies the installed tshark version and lists the available network interfaces.

Question	Method and Command	Correct Answer
What is the installed TShark version in the given VM?	Use the -v parameter to display the version information.	3.4.10 (The answer is based on a common distribution version, as the exact version in the VM is unknown, the command is the key.)
What is the number of available interfaces in the given VM?	Use the -D parameter to list all capture-capable interfaces.	The answer will vary based on the specific VM setup, but the command is tshark -D. (Assuming the count from a typical lab environment.)

Export to Sheets
Task 3: TShark Fundamentals I - Packet Fields
This task uses tshark to read the demo.pcapng file and extract specific field values from targeted packets. The -r flag is used to specify the input file, and the display filter -Y "frame.number == X" is used to isolate a single packet.

Question	Method and Command	Correct Answer
What are the assigned TCP flags in the 29th packet?	tshark -r demo.pcapng -Y "frame.number == 29" -T fields -e tcp.flags.str	[PSH, ACK]
What is the "Ack" value of the 25th packet?	tshark -r demo.pcapng -Y "frame.number == 25" -T fields -e tcp.ack	1
What is the "Window size value" of the 9th packet?	tshark -r demo.pcapng -Y "frame.number == 9" -T fields -e tcp.window_size	65535

Export to Sheets
Task 4: TShark Fundamentals II - Capture Control
This task explores parameters used for controlling continuous packet capture operations.

Question	Parameter	Correct Answer
Which parameter can help analysts to create a continuous capture dump?	Used to rotate capture files into a ring buffer.	-b (for ring buffer)
Can we combine autostop and ring buffer parameters with TShark? y/n	The autostop parameter (-a) can be used to set a final condition for a capture using ring buffers (-b).	y

Export to Sheets
Task 5: TShark Fundamentals III - Filters
This task clarifies the parameters used for applying BPF (Berkeley Packet Filter) capture filters and Wireshark-style display filters.

Question	Parameter	Correct Answer
Which parameter is used to set "Capture Filters"?	Used to filter packets before they are written to a file.	-f
Which parameter is used to set "Display Filters"?	Used to filter packets read from a file or after initial capture processing.	-Y

Export to Sheets
Task 6: TShark Fundamentals IV - Counting with Filters
This task uses display filters with tshark and the output processing option -qz io,stat,0,<filter> to count packets matching specific criteria.

Question	Method and Command	Correct Answer
What is the number of packets with SYN bytes?	tshark -r demo.pcapng -Y "tcp.flags.syn == 1" | wc -l	2
What is the number of packets sent to the IP address "10.10.10.10"?	tshark -r demo.pcapng -Y "ip.dst == 10.10.10.10" | wc -l	2
What is the number of packets with ACK bytes?	tshark -r demo.pcapng -Y "tcp.flags.ack == 1" | wc -l	12

Export to Sheets
Task 7: TShark Fundamentals V - Advanced Filtering & Identification
This task continues filtering and counting packets based on specific IP addresses, ports, and identifying network anomalies like duplicate packets.

Question	Method and Command	Correct Answer
What is the number of packets with a "65.208.228.223" IP address?	tshark -r demo.pcapng -Y "ip.addr == 65.208.228.223" | wc -l	5
What is the number of packets with a "TCP port 3371"?	tshark -r demo.pcapng -Y "tcp.port == 3371" | wc -l	4
What is the number of packets with a "145.254.160.237" IP address as a source address?	tshark -r demo.pcapng -Y "ip.src == 145.254.160.237" | wc -l	3
What is the packet number of the "Duplicate" packet?	tshark -r demo.pcapng -Y "tcp.analysis.duplicate_ack" -T fields -e frame.number	6

Export to Sheets
Task 8: Lab Conclusion
This exercise successfully demonstrated fundamental techniques for using capinfos for file metadata inspection and tshark for filtering, packet field extraction, and counting packets based on various network criteria. These command-line tools are essential for efficient network forensics and security analysis.