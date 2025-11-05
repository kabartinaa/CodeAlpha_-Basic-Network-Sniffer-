try:
	from scapy.all import sniff,IP,TCP,UDP,ICMP,ARP
except ImportError:
	print("install scpay correctly using -> apt install scapy and check via -> pip show scapy")
	exit()
	
def packet_callback(packet):
	pay_load_len=0
	
	
	if IP in packet:
		src_ip = packet[IP].src
		#print("src ip is " , src_ip)
		des_ip = packet[IP].dst
		#print("destination ip is ", des_ip)
		protocol = packet[IP].proto
		#print("protocol followed is ",protocol)
	
		protocol_name=""
		port_info = ""
	
	
		if TCP in packet:
			protocol_name = "TCP"
			prot_info = f"Sport = {packet[TCP].sport} , Dest port = {packet[TCP].dport}"
		elif UDP in packet:
			protocol_name = "UDP"
			port_info = f"Sport = {packet[UDP].sport} , Dest port = {packet[UDP].dport} "
		elif ICMP in packet:
			protocol_name = "ICMP"
			port_info = f" Type is {packet[ICMP].type} , Code is {packet[ICMP].code}"
		else:
			protocol_name = f"protocol type {protocol}"
	elif ARP in packet:
		protocol_name="ARP"
		src_ip = packet[ARP].psrc
		des_ip = packet[ARP].pdst
		op_type = "Request" if packet[ARP].op == 1 else "Response"
		port_info = f"Operation specified is {op_type}"
		
	print("*"*50)
	print(f"[+] protocol : {protocol_name} ")
	print(f"[+] Source : {src_ip} ")
	print(f"[+] Destination : {des_ip} ")
	if port_info:
		print(f"port inforamtion : {port_info}")
	
	print("pay load details")
	if 'Raw' in packet:
		pay_load_len = len(packet['Raw'].load)
		print(f"Pay load length : {pay_load_len}")
	
		
	
 

def start_sniffing(count=5):
	print(f"[+] sniffing starts max  count is {count}")
	sniff(
	prn = packet_callback,
	count=count,
	store=0
	)
	print("[+] sniffing completed")
	
if __name__=="__main__":
	start_sniffing(count=5)
