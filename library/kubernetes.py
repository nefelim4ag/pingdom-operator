#!/bin/python3

import ssl

from kubernetes import client, config
from kubernetes.client.rest import ApiException
from urllib3.exceptions import MaxRetryError
from library.watcher import Watcher

class Kubernetes:
    class HttpProxy:
        name = None
        namespace = None
        annotations: dict = None
        https = False
        hosts: list = None
        integrationids: list = None

        def __init__(self, httpproxy, integrations_mapping=None):
            self.name = httpproxy["metadata"]["name"]
            self.namespace = httpproxy["metadata"]["namespace"]
            self.annotations = httpproxy["metadata"]["annotations"]
            if httpproxy["spec"]["virtualhost"].get("tls"):
                self.https = True
            self.hosts = [httpproxy["spec"]["virtualhost"]["fqdn"]]
            self.integrationids = self._integrations(integrations_mapping)

        def _integrations(self, integrations_mapping=None):
            annotation = 'pingdom-operator.io/integrations'
            value = self.annotations.get(annotation)

            integrationids = []
            for integrationid_str in value.split(','):
                integrationid = None
                try:
                    integrationid = int(integrationid_str)
                # Handle mapped values
                except ValueError as e:
                    if integrations_mapping:
                        try:
                            integrationid = integrations_mapping[integrationid_str]
                        except KeyError as e:
                            print("No mapping for integration: \"{}\"".format(
                                integrationid_str))
                            raise e
                    else:
                        print("Ingress: {}/{} ~ annotations.{}: {}".format(
                            self.namespace, self.name, annotation, value))
                        raise e
                if int(integrationid) not in integrationids:
                    integrationids.append(int(integrationid))
            return integrationids

        def json(self):
            return {
                'name': self.name,
                'namespace': self.namespace,
                'annotations': self.annotations,
                'https': self.https,
                'hosts': self.hosts,
                'integrationids': self.integrationids
            }

    class HttpRoute(HttpProxy):
        def __init__(self, httproute, gateways, integrations_mapping=None):
            self.name = httproute["metadata"]["name"]
            self.namespace = httproute["metadata"]["namespace"]
            self.annotations = httproute["metadata"]["annotations"]
            self.hosts = httproute["spec"]["hostnames"]
            self.https = self._is_https(httproute, gateways)
            self.integrationids = self._integrations(integrations_mapping)

        def _is_https(self, httproute, gateways):
            protocols = []
            for ref in httproute["spec"].get("parentRefs", []):
                key = (ref.get("namespace", self.namespace), ref["name"])
                for gateway in gateways:
                    if key != (gateway["metadata"]["namespace"], gateway["metadata"]["name"]):
                        continue
                    for listener in gateway["spec"].get("listeners", []):
                        if ref.get("sectionName", listener["name"]) != listener["name"]:
                            continue
                        if ref.get("port", listener["port"]) != listener["port"]:
                            continue
                        hostname = listener.get("hostname", self.hosts[0])
                        if hostname != self.hosts[0] and not (
                                hostname.startswith("*.") and self.hosts[0].endswith(hostname[1:])):
                            continue
                        protocols.append(listener["protocol"])

            # No listeners found, assume https
            return not protocols or any(p.lower().endswith("https") for p in protocols)

    class Ingress:
        name = None
        namespace = None
        annotations: dict = None
        https = False
        hosts: list = None
        integrationids: list = None

        def __init__(self, ingress, integrations_mapping=None):
            self.name = ingress.metadata.name
            self.namespace = ingress.metadata.namespace
            self.annotations = ingress.metadata.annotations
            if ingress.spec.tls:
                self.https = True
            self.hosts = []
            for rule in ingress.spec.rules:
                self.hosts.append(rule.host)
            self.integrationids = self.__integrations(integrations_mapping)

        def __integrations(self, integrations_mapping=None):
            annotation = 'pingdom-operator.io/integrations'
            value = self.annotations.get(annotation)

            integrationids = []
            for integrationid_str in value.split(','):
                integrationid = None
                try:
                    integrationid = int(integrationid_str)
                # Handle mapped values
                except ValueError as e:
                    if integrations_mapping:
                        integrationid = integrations_mapping[integrationid_str]
                    else:
                        print("Ingress: {}/{} ~ annotations.{}: {}".format(
                            self.namespace, self.name, annotation, value))
                        raise e
                if int(integrationid) not in integrationids:
                    integrationids.append(int(integrationid))
            return integrationids

        def json(self):
            return {
                'name': self.name,
                'namespace': self.namespace,
                'annotations': self.annotations,
                'https': self.https,
                'hosts': self.hosts,
                'integrationids': self.integrationids
            }

    def __init__(self):
        try:
            config.load_incluster_config()
        except config.ConfigException:
            try:
                config.load_kube_config()
            except config.ConfigException:
                raise Exception("Could not configure kubernetes python client")

        self.is_exists_httpProxy = False
        self.is_exists_httpRoute = False
        self.check_enable_crd()

        self.ingresses = Watcher(
            "ingresses", client.NetworkingV1Api().list_ingress_for_all_namespaces)
        if self.is_exists_httpProxy:
            self.httpproxies = Watcher(
                "httpproxies", client.CustomObjectsApi().list_cluster_custom_object,
                "projectcontour.io", "v1", "httpproxies")
        if self.is_exists_httpRoute:
            self.httproutes = Watcher(
                "httproutes", client.CustomObjectsApi().list_cluster_custom_object,
                "gateway.networking.k8s.io", "v1", "httproutes")
            self.gateways = Watcher(
                "gateways", client.CustomObjectsApi().list_cluster_custom_object,
                "gateway.networking.k8s.io", "v1", "gateways")

        # Checks of not yet listed objects would be deleted
        self.ingresses.wait_sync()
        if self.is_exists_httpProxy:
            self.httpproxies.wait_sync()
        if self.is_exists_httpRoute:
            self.httproutes.wait_sync()
            self.gateways.wait_sync()

    def check_enable_crd(self):
        ApiextensionsV1Api = client.ApiextensionsV1Api()
        try:
            crd_list = ApiextensionsV1Api.list_custom_resource_definition()
        except ApiException as e:
            print(e)
            exit(1)
        except MaxRetryError as e:
            # MaxRetryError -> urllib3 SSLError -> ssl.SSLCertVerificationError
            cert_error = e.reason.args[0] if e.reason and e.reason.args else None
            if not isinstance(cert_error, ssl.SSLCertVerificationError):
                raise
            print("Can't verify the API server certificate: {}".format(cert_error.verify_message))
            # Python 3.13+ verifies certificates in the strict mode
            # 85, 86: missing Authority/Subject Key Identifier
            if cert_error.verify_code in [85, 86]:
                print("Cluster CA was most likely issued without Subject Key Identifier "
                      "(created by an old kubernetes version), CA rotation is required")
            exit(1)

        for item in crd_list.items:
            if "httpproxies.projectcontour.io" == item.metadata.name:
                self.is_exists_httpProxy = True
                print("Contour HTTPProxy: support enabled")
            if "httproutes.gateway.networking.k8s.io" == item.metadata.name:
                if any(v.name == "v1" and v.served for v in item.spec.versions):
                    self.is_exists_httpRoute = True
                    print("Gateway API HTTPRoute: support enabled")

    def pingdom_ingresses(self, integrations_mapping=None):
        for ingress in self.ingresses.items():
            # Add only ingresses with pingdom operator annotations
            for annotation in ingress.metadata.annotations:
                if annotation.startswith("pingdom-operator.io/"):
                    yield self.Ingress(ingress, integrations_mapping)
                    break

        if self.is_exists_httpProxy:
            for httpproxy in self.httpproxies.items():
                # Add only ingresses with pingdom operator annotations
                for annotation in httpproxy["metadata"].get("annotations", []):
                    if annotation.startswith("pingdom-operator.io/"):
                        yield self.HttpProxy(httpproxy, integrations_mapping)
                        break

        if self.is_exists_httpRoute:
            gateways = self.gateways.items()
            for httproute in self.httproutes.items():
                # Without hostnames there is nothing to check
                if not httproute["spec"].get("hostnames"):
                    continue
                for annotation in httproute["metadata"].get("annotations", []):
                    if annotation.startswith("pingdom-operator.io/"):
                        yield self.HttpRoute(httproute, gateways, integrations_mapping)
                        break

        return None
