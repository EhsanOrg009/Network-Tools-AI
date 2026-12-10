"""Async SDK fixture for deterministic completion and stream lifecycle tests."""

from contextlib import asynccontextmanager
from types import SimpleNamespace


def fake_completion(client, create):
    @asynccontextmanager
    async def session():
        async def generate(**kwargs):
            response = create(**kwargs)
            if not kwargs["stream"]:
                return response

            class Stream:
                async def __aenter__(self):
                    return self

                async def __aexit__(self, *args):
                    if hasattr(response, "close"):
                        response.close()

                async def __aiter__(self):
                    for chunk in response:
                        yield chunk

            return Stream()

        yield SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=generate)))
    client._generation_client = session
