# Kamailio as P-CSCF, I-CSCF and S-CSCF, and the TLS proxy of the P-CSCF (#3866).
#
#   docker build -t nextg-kamailio docker/kamailio
#   docker/kamailio/test.sh            # builds it and tests it
#
# Not published: whoever wants voice builds it. Kamailio is GPL-2.0-or-later. Its
# source is fetched here at one commit, and nothing of it is in this repository.
# The commit is newer than the last release, since no release has ims_qos_n5 yet.
FROM debian:bookworm-slim@sha256:7ff6ba31527b9e336162fa061746c366c4b2032f4d2cff2078bea43f78efe3f8 AS build
ARG KAMAILIO_COMMIT=29c096a5f66a049af5e869ff602f58f6ead98bf0
ARG JOBS=3
RUN apt-get update && apt-get install -y --no-install-recommends \
      bison ca-certificates cmake flex g++ gcc git libcurl4-openssl-dev libevent-dev \
      libjansson-dev libnghttp2-dev libsqlite3-dev libssl-dev libxml2-dev make pkg-config \
      python3 zlib1g-dev
# git checks each object against its hash, so the commit names the whole content.
RUN git init -q /src && cd /src \
 && git fetch -q --depth 1 https://github.com/kamailio/kamailio.git "$KAMAILIO_COMMIT" \
 && git checkout -q --detach FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "$KAMAILIO_COMMIT"
RUN cmake -S /src -B /build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/kamailio \
      -DMODULE_GROUP_NAME="" -DINCLUDE_MODULES="tm pv sl rr textops textopsx siputils maxfwd sanity xlog ipops sdpops nghttp2 db_sqlite cdp cdp_avp presence ims_dialog ims_usrloc_pcscf ims_registrar_pcscf ims_qos_n5 ims_icscf ims_usrloc_scscf ims_registrar_scscf ims_auth ims_isc" \
 && cmake --build /build -j"$JOBS" && cmake --install /build \
 && install -m 0644 /src/COPYING /opt/kamailio/COPYING \
 && install -m 0644 /src/misc/examples/ims/scscf/CxDataType_Rel7.xsd /opt/kamailio/CxDataType.xsd \
 && echo "https://github.com/kamailio/kamailio $KAMAILIO_COMMIT" > /opt/kamailio/SOURCE \
 && ln -sfn "$(dirname "$(find /opt/kamailio -name tm.so)")" /opt/kamailio/modules \
 && rm -rf /opt/kamailio/etc /opt/kamailio/share

FROM debian:bookworm-slim@sha256:7ff6ba31527b9e336162fa061746c366c4b2032f4d2cff2078bea43f78efe3f8 AS runtime
# netbase: /etc/protocols, without which Kamailio sets no TCP options.
RUN apt-get update && apt-get install -y --no-install-recommends \
      haproxy libcurl4 libevent-2.1-7 libevent-openssl-2.1-7 libjansson4 libnghttp2-14 libsqlite3-0 libssl3 libxml2 \
      netbase openssl sqlite3 \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 1000 ims && useradd -u 1000 -g 1000 -M -s /usr/sbin/nologin ims
COPY --from=build /opt/kamailio /opt/kamailio
RUN ! ldd /opt/kamailio/sbin/kamailio /opt/kamailio/modules/*.so | grep 'not found'
COPY templates /opt/ims/templates
COPY --chmod=0755 entrypoint.sh /opt/ims/entrypoint.sh
USER 1000:1000
ENTRYPOINT ["/opt/ims/entrypoint.sh"]

# For test.sh only: the image above with Python, for the peers of the test.
FROM runtime AS test
USER root
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 python3
COPY test /test
ENTRYPOINT ["python3", "-u", "/test/run.py"]

# The default target is the image without the test.
FROM runtime
