# Unobservable Chat

A multi-party, storage-free chat that hides not only what is said but whether anyone is talking.

Written in Go as a first-semester project.

## Build

```
go build -o bin/ ./cmd/...
```

## Run over Tor

This guide assumes that the relay and clients all run on the same machine. For separate machines, the procedure is 
basically the same, except a machine only runs the relay or a client (or multiple clients), with the matching Tor 
instance.

It's easiest to have everything in the same parent directory, let's call it `~/tor` or something, it doesn't matter

There are two tor instances: one makes the relay an onion service, the other is the clients' SOCKS proxy

Create these two files:

**server.torrc**

```
DataDirectory <dir, e.g. ~/tor/server-data>
SocksPort 0
HiddenServiceDir <dir, e.g. ~/tor/hs>
HiddenServicePort 9735 127.0.0.1:9735
```

**client.torrc**

```
DataDirectory <dir, e.g. ~/tor/client-data>
SocksPort 9052
SafeSocks 1
```

Start both, then the relay:

```sh
tor -f service.torrc
tor -f client.torrc
bin/relay
```

The onion address is in `<HiddenServiceDir>/hostname`. Each member then starts a client:

```sh
bin/tui -relay <onion address> -socks 127.0.0.1:9052
```

It asks for a name, a room, and the password. The first client in a room creates it, while later ones join with the 
same room name and password.

Without `-relay` and `-socks`, the client connects to a relay on `127.0.0.1:9735` directly, without Tor.

## Headless client

`bin/client` is the headless client, which reads lines from stdin and takes the password from the environment:

```sh
UC_PASSWORD='<password>' bin/client -name alice -room '<room>' -relay <onion address> -socks 127.0.0.1:9052
```

It kinda sucks and is only meant for testing; use `bin/tui` under normal circumstances.

Just like the TUI, without `-relay` and `-socks`, the client connects to a relay on `127.0.0.1:9735` directly, without 
Tor.

## Note
`cmd/naive`, `cmd/attack`, `cmd/generator`, `cmd/extract`, `classify/` and the nocover build 
are evaluation tools for the report's experiments. Never use naive or nocover to chat.