# netscan


A lab demostration of a botnet/worm that targets insecure telnet as the main spread and uses the 2.3.4 vtfspd exploit for ftp on targets and creates a revershell that connects to C2. Only really works with the netowork its made for as it probably can't handle 2 reverse shells or other stuff and also it is made for buildroot/busybox 


| Stage | What Happens |
|---|---|
| 1. Discovery | Ping-sweep + ARP merge + parallel port scan of the subnet |
| 2. Initial foothold | Dictionary attack over telnet with default creds (root:12345, admin:toor, ...) |
| 3. Spread | Copies itself to each victim via HTTP (:8899) and relaunches — victims infect others |
| 4. Exploit | vsftpd 2.3.4 smiley backdoor (`USER ... :)` → root shell on port 6200) |
| 5. Command & Control | Bots check in over IRC; the vsftpd victim runs a reverse shell (see events.log / shells.log) |
| Finale | Operator reads a planted flag file off the rooted box |

Running generates events.log (IRC check-ins) and shells.log (reverse-shell
transcripts). Both auto-delete on C2 shutdown (KEEP_LOGS=1 in compose to keep
them)


**Requriements unless you plan on modifying **
1. Docker Desktop you might also need wsl for windows idk for sure
2. terminal open in the project folder to run the commands you could get away using docker desktop but nah

netscan/

├── docker-compose.yml     the simulated network

├── scan.sh                the worm (runs on any busybox host)(maybe other distros too?)

├── c2.sh                  C2 listener, run by the C2 container at boot

├── RShellTerminal.sh      operator console for the reverse shell run on C2

├── sample_iw.txt          canned `iw` scan output 

├── passwords.txt          optional telnet wordlist (falls back to built-ins)

└── demo_flags/            planted files, mounted read-only into the target for docker


There is also a generated events.log and shells.log that delete after close and store some infomation that might be useful for C2 like IRC checkins and the reverseshell commands 



## main commands to run


docker compose up -d 


optional

	docker compose exec C2 netstat -ltn


run the worm on the scanner (inital machine)

	docker compose exec scanner sh -c "AP_TEST_FILE=./sample_iw.txt sh ./scan.sh 2>&1 | tee /proc/1/fd/1"
	
		...wait 45s... or so or open a new terminal

	
interact with the reverse shell	

	docker compose exec C2 sh /work/RShellTerminal.sh
	
		...type commands at bot>...like
		
		bot> hostname
		
		bot> id
		
		bot> uname -a
		
		bot> ls -la /home/flags/
		
		bot> cat /home/flags/SuccesfulRShell.txt
		

	
when done	
	docker compose down -v



