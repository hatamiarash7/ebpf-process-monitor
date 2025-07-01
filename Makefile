clean:
	rm -f monitor
	rm -f monitoring_bpf.*

build: clean
	go generate
	go build -o monitor ./monitor_objects.go ./monitoring_bpf.go