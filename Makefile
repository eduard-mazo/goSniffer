# goSniffer – tareas de desarrollo y ejemplos de uso
#
#   make            fmt-check + vet + test + build
#   make build      compila ./$(BINARY) (requiere cabeceras libpcap)
#   make test-unit  pruebas que no necesitan libpcap
#   make ui         abre la interfaz web (todas las opciones con formularios)
#   make web        compila la interfaz web (web/, Vue; necesita Node y pnpm)
#   make demo       genera capturas de ejemplo en demo/ y las decodifica
#   make dist-windows  paquete .zip para producción en Windows
#   make help       lista todos los objetivos
#
# Si libpcap-dev no está instalado en el sistema, se pueden indicar unas
# cabeceras/biblioteca alternativas:
#   make build PCAP_INCLUDE=/ruta/usr/include PCAP_LIB=/ruta/lib
#
# Los objetivos de captura en vivo (record, watch-*, values-*) necesitan
# privilegios: ejecútelos con sudo o dé capacidades al binario con
# 'make setcap'. Variables útiles:
#   make record IFACE=eth1 DATA=/srv/gosniffer
#   make watch-iec104 IFACE=eth1 ARGS="--filter analog --ca 1"
#   make analyze PCAP=planta.pcapng PROTO=modbus

BINARY   ?= 104Scan
GO       ?= go
DEMO_DIR ?= demo

# Ejemplos de uso
IFACE    ?= eth0
DATA     ?= data
SIGNALS  ?= examples/signals.csv
PROTO    ?= iec104
PCAP     ?=
ARGS     ?=
PREFIX   ?= /usr/local

PCAP_INCLUDE ?=
PCAP_LIB     ?=
ifneq ($(PCAP_INCLUDE),)
export CGO_CFLAGS += -I$(PCAP_INCLUDE)
endif
ifneq ($(PCAP_LIB),)
export CGO_LDFLAGS += -L$(PCAP_LIB)
endif

.PHONY: all build test test-unit race cover vet fmt fmt-check tidy ui web web-check web-dev demo demo-values clean help \
	setcap record watch-iec104 watch-modbus values-iec104 values-modbus analyze install \
	windows windows-vet dist-windows

all: fmt-check vet windows-vet test web-check build

build: web ## Compila el binario (con la interfaz web)
	$(GO) build -o $(BINARY) .

# ---------------------------------------------------------------------------
# Interfaz web (web/: Vue 3 + Tailwind + Vite, el mismo sistema que ROCIO).
# Se compila en internal/webui/static y el binario la embebe: en producción
# no hace falta Node. Sin compilarla, el binario funciona y la página
# explica cómo incluirla. Solo se recompila si cambió algo en web/.

WEB_DEPS := web/node_modules/.modules.yaml
WEB_OUT  := internal/webui/static/index.html
WEB_SRC  := $(shell find web/src web/public -type f 2>/dev/null) web/index.html web/vite.config.ts \
	web/package.json web/pnpm-lock.yaml web/tsconfig.json web/tsconfig.app.json

# pnpm reescribe este fichero en cada instalación: marca para no reinstalar.
$(WEB_DEPS): web/package.json web/pnpm-lock.yaml
	cd web && pnpm install --frozen-lockfile
	@touch $@

$(WEB_OUT): $(WEB_DEPS) $(WEB_SRC)
	cd web && pnpm build

web: $(WEB_OUT) ## Compila la interfaz web en internal/webui/static (Node y pnpm)

web-check: $(WEB_DEPS) ## vue-tsc + vitest de la interfaz web
	cd web && pnpm typecheck && pnpm test

web-dev: $(WEB_DEPS) ## Vite con recarga en caliente; /api va a un «104Scan ui» en marcha (UI_TARGET)
	cd web && pnpm dev

test: ## Todas las pruebas (incluye las que compilan contra libpcap)
	$(GO) test ./...

# Windows: Npcap se carga en tiempo de ejecución (wpcap.dll), así que el .exe
# se compila sin cgo desde cualquier sistema.
WIN_ARCH ?= amd64
WIN_DIST := dist/goSniffer-windows-$(WIN_ARCH)

windows: web ## Compila 104Scan.exe para Windows con la interfaz web (sin cgo)
	GOOS=windows GOARCH=$(WIN_ARCH) CGO_ENABLED=0 $(GO) build -trimpath -o $(BINARY).exe .

windows-vet: ## go vet del código específico de Windows (servicio, nombres de interfaz)
	GOOS=windows GOARCH=$(WIN_ARCH) CGO_ENABLED=0 $(GO) vet ./...

dist-windows: windows ## Paquete .zip para producción en Windows (exe, scripts de servicio, mapa de señales, README)
	rm -rf $(WIN_DIST) $(WIN_DIST).zip
	mkdir -p $(WIN_DIST)
	cp $(BINARY).exe deploy/windows/install-services.ps1 deploy/windows/uninstall-services.ps1 README.md $(WIN_DIST)/
	cp examples/signals.csv $(WIN_DIST)/signals.csv
	cd dist && zip -qr goSniffer-windows-$(WIN_ARCH).zip goSniffer-windows-$(WIN_ARCH)
	@echo "Paquete: $(WIN_DIST).zip"

test-unit: ## Pruebas sin libpcap (decodificadores, reensamblado, grabación, valores)
	$(GO) test ./internal/capture/ ./internal/filter/ ./internal/iec104/ ./internal/modbus/ \
		./internal/tcpstream/ ./internal/rotate/ ./internal/recorder/ ./internal/process/ ./internal/webui/ ./internal/guard/

race: ## Pruebas con el detector de carreras
	$(GO) test -race ./...

cover: ## Cobertura de los paquetes internos
	$(GO) test -coverprofile=coverage.out ./internal/...
	$(GO) tool cover -func=coverage.out | tail -1

vet: ## go vet
	$(GO) vet ./...

fmt: ## Formatea el código
	gofmt -w .

fmt-check: ## Falla si hay ficheros sin formatear
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "Sin formatear:"; echo "$$out"; exit 1; fi

tidy: ## go mod tidy
	$(GO) mod tidy

ui: build ## Abre la interfaz web en http://127.0.0.1:8104 (ARGS="--listen 127.0.0.1:9000")
	./$(BINARY) ui $(ARGS)

# ---------------------------------------------------------------------------
# Demostración (no necesita privilegios ni red)

demo: build ## Genera capturas de demostración y las decodifica
	$(GO) run ./tools/gendemo -out $(DEMO_DIR)
	./$(BINARY) sniff iec104 -r $(DEMO_DIR)/iec104_demo.pcap --compact
	./$(BINARY) sniff iec104 -r $(DEMO_DIR)/iec104_transport.pcap --compact
	./$(BINARY) sniff iec104 -r $(DEMO_DIR)/iec104_short_asdu.pcap --compact --cot-size 1 --ca-size 1 --ioa-size 2
	./$(BINARY) sniff modbus -r $(DEMO_DIR)/modbus_demo.pcap --compact
	./$(BINARY) sniff modbus -r $(DEMO_DIR)/modbus_rtu.pcap --compact --rtu --port 4001
	./$(BINARY) sniff modbus -r $(DEMO_DIR)/modbus_udp.pcap --compact --udp
	@$(MAKE) --no-print-directory demo-values

demo-values: build ## Exporta valores de proceso de las capturas de demo (JSON, tabla de puntos, grabación)
	@test -f $(DEMO_DIR)/iec104_demo.pcap || $(GO) run ./tools/gendemo -out $(DEMO_DIR)
	rm -rf $(DEMO_DIR)/values $(DEMO_DIR)/rec $(DEMO_DIR)/points-*.csv
	# Valores con nombre y unidades del mapa de señales; se graba además la captura en bruto
	./$(BINARY) sniff iec104 -r $(DEMO_DIR)/iec104_demo.pcap --compact --signals $(SIGNALS) \
		--json $(DEMO_DIR)/values/iec104.jsonl --points-out $(DEMO_DIR)/points-iec104.csv --write $(DEMO_DIR)/rec
	# Solo el resumen (modo servicio)
	./$(BINARY) sniff modbus -r $(DEMO_DIR)/modbus_demo.pcap --quiet --signals $(SIGNALS) \
		--json $(DEMO_DIR)/values/modbus.jsonl --points-out $(DEMO_DIR)/points-modbus.csv
	# Grabación en bruto troceada por tamaño
	./$(BINARY) record -r $(DEMO_DIR)/modbus_demo.pcap --out $(DEMO_DIR)/rec --prefix modbus --rotate-size 1KB
	@echo; echo "Tabla de puntos IEC 104 ($(DEMO_DIR)/points-iec104.csv):"; cut -d, -f1-12 $(DEMO_DIR)/points-iec104.csv
	@echo; echo "Primer valor Modbus ($(DEMO_DIR)/values/modbus.jsonl):"; head -1 $(DEMO_DIR)/values/modbus.jsonl
	@echo; ls -l $(DEMO_DIR)/rec

# ---------------------------------------------------------------------------
# Ejemplos de uso en vivo (necesitan privilegios: sudo o 'make setcap')

setcap: build ## Permite capturar sin root (Linux): capacidades CAP_NET_RAW/CAP_NET_ADMIN
	sudo setcap cap_net_raw,cap_net_admin=eip ./$(BINARY)

record: build ## Graba el tráfico IEC 104/Modbus de IFACE en DATA/pcap (100MB/1h, 7 días, 20GB)
	./$(BINARY) record -i $(IFACE) --out $(DATA)/pcap --rotate-size 100MB --rotate-every 1h \
		--keep 7d --max-disk 20GB $(ARGS)

watch-iec104: build ## Muestra IEC 104 en vivo con nombres de SIGNALS
	./$(BINARY) sniff iec104 -i $(IFACE) --compact --signals $(SIGNALS) $(ARGS)

watch-modbus: build ## Muestra Modbus en vivo con nombres de SIGNALS
	./$(BINARY) sniff modbus -i $(IFACE) --compact --signals $(SIGNALS) $(ARGS)

values-iec104: build ## Registra los valores IEC 104 en DATA (JSON diario + tabla de puntos), sin salida por trama
	./$(BINARY) sniff iec104 -i $(IFACE) --quiet --signals $(SIGNALS) \
		--json $(DATA)/values/iec104.jsonl --rotate-every 24h --keep 90d \
		--points-out $(DATA)/points-iec104.csv $(ARGS)

values-modbus: build ## Registra los valores Modbus en DATA (JSON diario + tabla de puntos), sin salida por trama
	./$(BINARY) sniff modbus -i $(IFACE) --quiet --signals $(SIGNALS) \
		--json $(DATA)/values/modbus.jsonl --rotate-every 24h --keep 90d \
		--points-out $(DATA)/points-modbus.csv $(ARGS)

analyze: build ## Extrae los valores de una captura: make analyze PCAP=f.pcap [PROTO=modbus]
	@test -n "$(PCAP)" || { echo "Indique PCAP=fichero.pcap"; exit 1; }
	./$(BINARY) sniff $(PROTO) -r $(PCAP) --quiet --signals $(SIGNALS) \
		--json $(DATA)/analysis/$(notdir $(basename $(PCAP)))-$(PROTO).jsonl \
		--points-out $(DATA)/analysis/$(notdir $(basename $(PCAP)))-$(PROTO)-points.csv $(ARGS)

install: build ## Instala binario, servicios systemd y configuración de ejemplo (requiere root)
	install -D -m 0755 $(BINARY) $(DESTDIR)$(PREFIX)/bin/$(BINARY)
	install -D -m 0644 deploy/gosniffer-record.service $(DESTDIR)/etc/systemd/system/gosniffer-record.service
	install -D -m 0644 deploy/gosniffer-values@.service $(DESTDIR)/etc/systemd/system/gosniffer-values@.service
	test -e $(DESTDIR)/etc/default/gosniffer || install -D -m 0644 deploy/gosniffer.default $(DESTDIR)/etc/default/gosniffer
	test -e $(DESTDIR)/etc/gosniffer/signals.csv || install -D -m 0644 examples/signals.csv $(DESTDIR)/etc/gosniffer/signals.csv
	@echo "Edite /etc/default/gosniffer y /etc/gosniffer/signals.csv, y después:"
	@echo "  systemctl daemon-reload"
	@echo "  systemctl enable --now gosniffer-record gosniffer-values@iec104 gosniffer-values@modbus"

clean: ## Borra binarios, cobertura, paquetes, capturas de demostración y la web compilada
	rm -f $(BINARY) $(BINARY).exe coverage.out
	rm -rf $(DEMO_DIR) dist
	find internal/webui/static -mindepth 1 ! -name fallback.html -exec rm -rf {} +

help: ## Muestra esta ayuda
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'
