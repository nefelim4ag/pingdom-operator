#!/bin/python3

import logging
import os
import threading

from kubernetes import watch

WATCH_TIMEOUT = 1200


class Watcher:
    def __init__(self, name, list_func, *args):
        self.name = name
        self.list_func = list_func
        self.args = args
        self._items = {}
        self._lock = threading.Lock()
        self._synced = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def wait_sync(self):
        self._synced.wait()

    def items(self):
        with self._lock:
            return list(self._items.values())

    def _run(self):
        try:
            while True:
                self._list_and_watch()
        except Exception:
            logging.exception("Watch {} failed".format(self.name))
            os._exit(1)

    def _list_and_watch(self):
        response = self.list_func(*self.args, _request_timeout=60)
        # Custom objects are plain dicts
        if isinstance(response, dict):
            items = response["items"]
            resource_version = response["metadata"]["resourceVersion"]
        else:
            items = response.items
            resource_version = response.metadata.resource_version

        with self._lock:
            self._items = {self._key(item): item for item in items}
        self._synced.set()

        stream = watch.Watch().stream(
            self.list_func, *self.args,
            resource_version=resource_version,
            timeout_seconds=WATCH_TIMEOUT,
            # Do not hang forever on a dead connection
            _request_timeout=(10, WATCH_TIMEOUT + 30))
        for event in stream:
            key = self._key(event["object"])
            with self._lock:
                if event["type"] == "DELETED":
                    self._items.pop(key, None)
                else:
                    self._items[key] = event["object"]

    @staticmethod
    def _key(item):
        if isinstance(item, dict):
            return item["metadata"]["namespace"], item["metadata"]["name"]
        return item.metadata.namespace, item.metadata.name
