from scapy.all import get_if_list, sniff # type: ignore
import threading
import matplotlib.pyplot as plt # type: ignore

stop_sniffing = False
times = []
sizes = []
start_time = None
bytes_this_second = 0
last_time = None

plt.ion()
fig, ax = plt.subplots()
line, = ax.plot([], [], 'b-')
ax.set_title("Real-time Network Traffic")
ax.set_xlabel("Time (seconds)")
ax.set_ylabel("Packet Size (bytes)")
ax.grid(True)


def stop_listener():
    global stop_sniffing
    input("Press Enter to stop sniffing...\n")
    stop_sniffing = True


def packet_handler(pkt):
    print(pkt.summary())
    global start_time, last_time, bytes_this_second
    
    if start_time is None:
        start_time = pkt.time
        last_time = pkt.time

    bytes_this_second += len(pkt)

    if pkt.time - last_time >= 1:
        times.append(pkt.time - start_time)
        sizes.append(bytes_this_second)

        bytes_this_second = 0
        last_time = pkt.time
    
    # Keep only the last 50 packets to prevent lag
    if len(times) > 50:
        times.pop(0)
        sizes.pop(0)

    # Update the graph line
    line.set_data(times, sizes)

    # Rescale axes automatically
    ax.relim()
    ax.autoscale_view()
    
    # Refresh the canvas
    plt.pause(0.01)


def should_stop(pkt):
    return stop_sniffing

threading.Thread(target=stop_listener, daemon= True).start()

sniff(prn=packet_handler,stop_filter=should_stop,store=False)

print("Sniffing Stopped\n")

