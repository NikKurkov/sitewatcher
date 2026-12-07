# The upstream image, pinned by its multi-architecture index digest
# (commit e2bae0f, SiteWatcher 0.4.0, linux/amd64 and linux/arm64).
FROM ghcr.io/nikkurkov/sitewatcher@sha256:c66f8916f531331b11c732ee389f2d255e68f21707e155e5db76454c54894e8d

USER root
COPY entrypoint.sh /usr/local/bin/mos-entrypoint
COPY mos-account /usr/local/bin/mos-account
RUN sed -i 's/\r$//' /usr/local/bin/mos-entrypoint /usr/local/bin/mos-account \
    && chmod 0755 /usr/local/bin/mos-entrypoint /usr/local/bin/mos-account
USER sitewatcher

ENTRYPOINT ["/usr/local/bin/mos-entrypoint"]
CMD ["sitewatcher", "web"]
