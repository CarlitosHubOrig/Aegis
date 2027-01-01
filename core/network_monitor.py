
import psutil
import socket
import ipaddress


class NetworkMonitor:

    def __init__(self):

        self.known_destinations = set()
        self.new_destinations = set()

        self.initialized = False

    def format_address(self, address):

        if not address:
            return "—"

        ip = address.ip
        port = address.port

        if ":" in ip:
            return f"[{ip}]:{port}"

        return f"{ip}:{port}"

    def classify_address(self, address):

        if not address:
            return "Sin destino"

        try:

            ip = ipaddress.ip_address(
                address.ip.split("%")[0]
            )

            if ip.is_loopback:

                return "Local"

            if ip.is_multicast:

                return "Multicast"

            if ip.is_global:

                return "Externa"

            return "Local / privada"

        except ValueError:

            return "Desconocida"

    def get_process(self, pid, cache):

        if pid in cache:

            return cache[pid]

        name = "Desconocido"
        path = "No disponible"
        started = None

        if pid is not None:

            try:

                process = psutil.Process(pid)

                name = process.name()

                path = process.exe()
                started = process.create_time()

            except (
                psutil.NoSuchProcess,
                psutil.AccessDenied
            ):

                pass

        cache[pid] = (name, path, started)

        return name, path, started

    def scan(self):

        results = []
        process_cache = {}

        try:

            connections = psutil.net_connections(
                kind="inet"
            )

        except (psutil.AccessDenied, OSError) as error:

            return None, str(error)

        for connection in connections:

            pid = connection.pid

            name, path, started = self.get_process(
                pid, process_cache
            )

            protocol = (

                "TCP"

                if connection.type == socket.SOCK_STREAM

                else "UDP"
            )

            scope = self.classify_address(
                connection.raddr
            )

            if connection.status == "LISTEN":

                scope = "Escucha"

            remote_ip = (

                connection.raddr.ip

                if connection.raddr

                else ""
            )

            identity = (

                path.lower()

                if path != "No disponible"

                else f"{name}:{pid}"
            )

            destination = (identity, remote_ip)

            if scope == "Externa":

                if destination not in self.known_destinations:

                    self.known_destinations.add(
                        destination
                    )

                    if self.initialized:

                        self.new_destinations.add(
                            destination
                        )

            is_new = (

                scope == "Externa"

                and destination in self.new_destinations
            )

            results.append({

                "name": name,

                "pid": pid,

                "process_started": started,
                "local_ip": connection.laddr.ip if connection.laddr else "",

                "protocol": protocol,

                "local": self.format_address(
                    connection.laddr
                ),

                "remote": self.format_address(
                    connection.raddr
                ),

                "status": (
                    connection.status
                    if protocol == "TCP"
                    else "Sin estado TCP"
                ),

                "scope": scope,

                "new": is_new,

                "destination": destination,

                "path": path
            })

        self.initialized = True

        results.sort(

            key=lambda item: (

                not item["new"],

                item["scope"] != "Externa",

                item["name"].lower()
            )
        )

        return results, None

    def recognize_destinations(self, connections):

        for connection in connections:

            self.new_destinations.discard(
                connection["destination"]
            )

def matches_connection(connection, text, mode="Todo"):
    query=text.strip().casefold()
    if not query: return True
    name=str(connection.get("name","")); path=str(connection.get("path","")); pid=str(connection.get("pid",""))
    local=str(connection.get("local","")); remote=str(connection.get("remote",""))
    def endpoint(value):
        if ":" not in value: return value,""
        address,port=value.rsplit(":",1)
        return address.strip("[]"),port
    ip1,p1=endpoint(local); ip2,p2=endpoint(remote)
    if mode=="Puerto":
        return len(query)<=5 and query.isdecimal() and int(query)<=65535 and any(p.isdecimal() and int(p)==int(query) for p in (p1,p2))
    hay={"Programa":name+" "+path,"IP":ip1+" "+ip2,"PID":pid,"Todo":" ".join((name,path,pid,local,remote))}
    return query in hay.get(mode,hay["Todo"]).casefold()
