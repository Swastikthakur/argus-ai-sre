"""Optional OpenTelemetry export of actual service request spans."""

import os
from contextlib import contextmanager

_configured = False


def configure():
    global _configured
    if _configured or not os.getenv("ARGUS_OTLP_ENDPOINT"):
        return
    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace.export import BatchSpanProcessor
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    provider = TracerProvider(resource=Resource.create({"service.name": "argus-" + os.getenv("ARGUS_SERVICE", "api")}))
    provider.add_span_processor(
        BatchSpanProcessor(OTLPSpanExporter(endpoint=os.environ["ARGUS_OTLP_ENDPOINT"], timeout=3))
    )
    trace.set_tracer_provider(provider)
    _configured = True


@contextmanager
def service_span(service, path, headers):
    configure()
    if not _configured:
        yield None
        return
    from opentelemetry import trace, propagate

    tracer = trace.get_tracer("argus.demo")
    with tracer.start_as_current_span(service + " " + path, context=propagate.extract(dict(headers))) as span:
        span.set_attribute("argus.demo.service", service)
        span.set_attribute("http.route", path)
        yield span
