# Process Monitoring Using eBPF

It's a simple process monitoring tool using eBPF. The initial idea was taken from [this article](https://ebpfchirp.substack.com/p/building-a-real-time-process-monitor) and developed into a more complete version.

![sc](.github/sc.png)

## Requirements

- [Golang](https://go.dev/doc/install)
- [bpftool](https://github.com/libbpf/bpftool)

## How-To

Install required packages

```bash
go install github.com/cilium/ebpf/cmd/bpf2go@latest
```

Build the project

```bash
make build
```

Run the binary with root privileges

```bash
sudo ./monitor
```

## Contributing 🤝

Don't be shy and reach out to us if you want to contribute 😉

1. Fork it!
2. Create your feature branch: `git checkout -b my-new-feature`
3. Commit your changes: `git commit -am 'Add some feature'`
4. Push to the branch: `git push origin my-new-feature`
5. Submit a pull request

## Issues 🐛

Each project may have many problems. Contributing to the better development of this project by [reporting them](https://github.com/hatamiarash7/ebpf-process-monitor/issues). 👍
