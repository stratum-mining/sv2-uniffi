# sv2python

The Python language bindings for the [Stratum V2 Reference implementation](https://github.com/stratum-mining/stratum).

## Build and install locally

```shell
# Install dependencies
pip3 install --requirement requirements.txt

# Generate the bindings
bash ./scripts/generate-linux.sh
## OR
bash ./scripts/generate-macos.sh

# Install the package
pip3 install -e .
```

## Run examples

`examples/server_example.py` is a mining server that miners and proxies can connect to: it opens channels, gives out work and checks shares, on block templates it makes up. It listens on `127.0.0.1:34254` unless it is given another host and port, and the public key of its authority is `9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72`.

```shell
python3 examples/server_example.py
```

`examples/client_example.py` sets up a connection to it. In another terminal:

```shell
python3 examples/client_example.py
```

## Install from PyPI

todo
