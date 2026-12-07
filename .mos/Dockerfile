# The upstream image, pinned by its multi-architecture index digest
# (commit 3ec2113, SiteWatcher 0.4.0, linux/amd64 and linux/arm64).
FROM ghcr.io/nikkurkov/sitewatcher@sha256:7457503c0698c212acd3a7c88bfa26c37ef0bad2138bfdcc8434f83c7013362e

USER root
COPY entrypoint.py /usr/local/bin/mos-entrypoint
COPY mos-account /usr/local/bin/mos-account
RUN sed -i 's/\r$//' /usr/local/bin/mos-entrypoint /usr/local/bin/mos-account \
    && chmod 0755 /usr/local/bin/mos-entrypoint /usr/local/bin/mos-account
USER sitewatcher

ENTRYPOINT ["/usr/local/bin/mos-entrypoint"]
CMD ["sitewatcher", "web"]
