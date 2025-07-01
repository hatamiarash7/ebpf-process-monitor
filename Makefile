clean:
	rm -f monitor
	rm -f monitoring_bpf.*

build: clean
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > ebpf/vmlinux.h
	go generate
	go build -o monitor ./monitor_objects.go ./monitoring_bpf.go