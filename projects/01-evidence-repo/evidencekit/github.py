"""Adapter so collectors can call get_json() on the Chapter 9 client.

get_json follows pagination for list endpoints and returns everything.
"""


class Paged:
    def __init__(self, client):
        self.client = client

    def get_json(self, path):
        data, _ = self.client.get(path)
        if isinstance(data, list):
            return list(self.client.paginate(path))
        return data
