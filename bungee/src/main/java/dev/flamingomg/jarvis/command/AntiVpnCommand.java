package dev.flamingomg.jarvis.command;

import net.md_5.bungee.api.CommandSender;
import net.md_5.bungee.api.ProxyServer;
import net.md_5.bungee.api.plugin.Command;
import net.md_5.bungee.api.plugin.Plugin;
import net.md_5.bungee.api.plugin.TabExecutor;
import dev.flamingomg.jarvis.client.JarvisClient;
import dev.flamingomg.jarvis.config.ConfigManager;
import dev.flamingomg.jarvis.detection.BanCache;
import dev.flamingomg.jarvis.detection.FloodGuard;
import dev.flamingomg.jarvis.diag.Diagnostico;
import dev.flamingomg.jarvis.i18n.Messages;
import dev.flamingomg.jarvis.sync.SyncClient;

import net.kyori.adventure.text.serializer.bungeecord.BungeeComponentSerializer;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import net.kyori.adventure.text.format.TextDecoration;

import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;

public final class AntiVpnCommand extends Command implements TabExecutor {

    private static final List<String> SUB = List.of("key", "link", "stats", "doctor", "reload", "blacklist",
            "unblacklist", "whitelist", "unwhitelist", "alts");

    private final JarvisClient client;
    private final ProxyServer proxy;
    private final BanCache banCache;
    private final ConfigManager config;
    private final Plugin plugin;
    private final FloodGuard floodGuard;
    private final SyncClient syncClient;
    private final dev.flamingomg.jarvis.listener.DetectionListener listener;
    private final Runnable vincularSinClave;
    private final java.util.function.Supplier<dev.flamingomg.jarvis.client.AvisoSinVincular.Vinculacion> vinculacion;
    private final dev.flamingomg.jarvis.client.AvisoSinVincular.LineasDeLink<net.md_5.bungee.api.connection.ProxiedPlayer>
            enlace;

    public AntiVpnCommand(JarvisClient client, ProxyServer proxy,
                          BanCache banCache, ConfigManager config,
                          Plugin plugin, FloodGuard floodGuard, SyncClient syncClient,
                          dev.flamingomg.jarvis.listener.DetectionListener listener, Runnable vincularSinClave,
                          java.util.function.Supplier<dev.flamingomg.jarvis.client.AvisoSinVincular.Vinculacion> vinculacion,
                          dev.flamingomg.jarvis.client.AvisoSinVincular.LineasDeLink<
                                  net.md_5.bungee.api.connection.ProxiedPlayer> enlace) {
        super("antivpn", "jarvis.command", "jarvis", "avpn");
        this.listener = listener;
        this.vincularSinClave = vincularSinClave;
        this.vinculacion = vinculacion;
        this.enlace = enlace;
        this.client = client;
        this.proxy = proxy;
        this.banCache = banCache;
        this.config = config;
        this.plugin = plugin;
        this.floodGuard = floodGuard;
        this.syncClient = syncClient;
    }

    private String m(String key) { return Messages.get(client.locale(), key); }
    private void send(CommandSender s, Component c) { s.sendMessage(BungeeComponentSerializer.get().serialize(c)); }

    @Override
    public void execute(CommandSender sender, String[] args) {
        if (args.length == 0) { sendHelp(sender); return; }
        switch (args[0].toLowerCase(Locale.ROOT)) {
            case "key"       -> setKey(sender, args);
            case "link"      -> link(sender);
            case "blacklist"   -> blacklist(sender, args, false);
            case "unblacklist" -> blacklist(sender, args, true);
            case "whitelist"   -> whitelist(sender, args, false);
            case "unwhitelist" -> whitelist(sender, args, true);
            case "alts"        -> alts(sender, args);
            case "stats"     -> stats(sender);
            case "doctor"    -> doctor(sender);
            case "reload"    -> {

                if (!sender.hasPermission("jarvis.admin")) { noPermission(sender); return; }
                String claveAntes = config.getString("backend.license-key", "");
                if (!config.reload()) {
                    send(sender, pre().append(Component.text(m("cmd.reloadFail"), NamedTextColor.RED)));
                    return;
                }
                client.claveRecargada(claveAntes);
                floodGuard.reconfigure();
                banCache.reconfigure();
                client.cache().invalidateAll();
                proxy.getScheduler().runAsync(plugin, () -> {
                    client.ensureReady();
                    client.fetchAndSyncBans(banCache);
                    client.refreshConfig();
                    syncClient.reconnectIfKeyChanged();
                });
                if (isBlank(config.getString("backend.license-key", ""))) vincularSinClave.run();
                if (config.estadoClave() == ConfigManager.EstadoClave.MAL_FORMADA) {
                    send(sender, pre().append(Component.text("config.yml: " + m("cmd.invalidkey"),
                            NamedTextColor.RED)));
                    return;
                }
                send(sender, pre().append(Component.text(m("cmd.reloaded"), NamedTextColor.GREEN)));
            }
            default -> sendHelp(sender);
        }
    }

    private void link(CommandSender sender) {
        if (!sender.hasPermission("jarvis.admin")) { noPermission(sender); return; }
        net.md_5.bungee.api.connection.ProxiedPlayer p =
                sender instanceof net.md_5.bungee.api.connection.ProxiedPlayer x ? x : null;
        boolean consola = sender == proxy.getConsole();
        Locale idioma = p == null ? null : p.getLocale();
        String loc = idioma == null ? null : idioma.toLanguageTag();
        proxy.getScheduler().runAsync(plugin, () -> {
            for (dev.flamingomg.jarvis.client.AvisoSinVincular.Linea l : enlace.de(p, loc, consola)) {
                send(sender, pintar(l));
            }
        });
    }

    private static Component pintar(dev.flamingomg.jarvis.client.AvisoSinVincular.Linea l) {
        NamedTextColor color = switch (l.tono()) {
            case ROJO  -> NamedTextColor.RED;
            case AMBAR -> NamedTextColor.YELLOW;
            case GRIS  -> NamedTextColor.GRAY;
        };
        Component linea = Component.text(l.texto(), color);
        if (l.enlace() == null) return linea;
        return linea.append(Component.text(" ")).append(Component.text(l.enlace(), NamedTextColor.AQUA)
                .decorate(TextDecoration.UNDERLINED)
                .clickEvent(net.kyori.adventure.text.event.ClickEvent.openUrl(l.enlace())));
    }

    private void setKey(CommandSender sender, String[] args) {
        if (!sender.hasPermission("jarvis.admin")) { noPermission(sender); return; }
        if (args.length < 2) {
            send(sender, pre().append(Component.text(m("cmd.usage"), NamedTextColor.RED)));
            return;
        }
        String newKey = ConfigManager.claveDeLosArgumentos(args);
        if (newKey == null) {
            send(sender, pre().append(Component.text(m("cmd.invalidkey"), NamedTextColor.RED)));
            return;
        }
        if (!config.setKey(newKey)) {
            send(sender, pre().append(Component.text(m("cmd.savefail"), NamedTextColor.RED)));
            return;
        }
        send(sender, pre().append(Component.text(m("cmd.keysaved"), NamedTextColor.YELLOW)));

        proxy.getScheduler().runAsync(plugin, () -> {
            boolean ok = client.ensureReady();
            if (ok) {
                client.fetchAndSyncBans(banCache);
                send(sender, pre().append(Component.text(m("cmd.active"), NamedTextColor.GREEN)));
            } else if (client.keyRejected()) {
                send(sender, pre().append(Component.text(m("cmd.keyrejected"), NamedTextColor.RED)));
            } else {
                send(sender, pre().append(Component.text(m("cmd.validatefail"), NamedTextColor.YELLOW)));
            }
            syncClient.reconnectIfKeyChanged();
        });
    }

    private void stats(CommandSender sender) {
        if (!sender.hasPermission("jarvis.admin")) { noPermission(sender); return; }
        send(sender, pre().append(Component.text(m("cmd.statsTitle"), NamedTextColor.AQUA)));

        var estado = client.protectionState();
        if (estado.isProtecting()) {
            send(sender, pre().append(Component.text(m("cmd.protected"), NamedTextColor.GREEN)));
        } else {
            switch (estado) {
                case DEGRADED -> {
                    send(sender, pre().append(Component.text(m("cmd.degraded"), NamedTextColor.YELLOW)));
                    send(sender, pre().append(Component.text(m(client.causaDegradado().clave()), NamedTextColor.GRAY)));
                }
                case BEHIND_PROXY -> send(sender, pre().append(Component.text(m("cmd.behindProxy"), NamedTextColor.YELLOW)));
                default -> {
                    send(sender, pre().append(Component.text(m("cmd.unprotected"), NamedTextColor.RED)));
                    if (client.keyRejected()) {
                        send(sender, pre().append(Component.text(m("cmd.keyrejected"), NamedTextColor.RED)));
                    }
                }
            }
        }

        send(sender, kv(m("cmd.version"), dev.flamingomg.jarvis.JarvisBungeePlugin.VERSION));

        send(sender, kv(m("cmd.ipcache"), String.valueOf(client.cache().estimatedSize())));
        send(sender, kv(m("cmd.blockedips"), String.valueOf(banCache.size())));
        send(sender, kv(m("cmd.online"), String.valueOf(proxy.getOnlineCount())));
    }

    private void doctor(CommandSender sender) {
        if (!sender.hasPermission("jarvis.admin")) { noPermission(sender); return; }
        long ahora = System.currentTimeMillis();
        var datos = new Diagnostico.Datos(
                client.protectionState(),
                client.keyRejected(),
                client.signer() != null && client.signer().hasSecret(),
                !isBlank(config.getString("backend.license-key", "")),
                client.clock().offsetMs(),
                syncClient.streamVivo(),
                syncClient.ultimoRechazo(),
                listener.privateIpWatch().privadaReciente(ahora, VENTANA_IP_PRIVADA_MS),
                listener.privateIpWatch().algunaVista(),
                banCache.size(),
                config.motivoCargaFallida(),
                vinculacion.get(),
                config.claveProvisional(),
                client.causaDegradado());

        send(sender, pre().append(Component.text(m("cmd.doctorTitle"), NamedTextColor.AQUA)));
        var lineas = Diagnostico.revisar(datos);
        for (var l : lineas) send(sender, pintar(l));
        if (Diagnostico.peor(lineas) == Diagnostico.Nivel.OK) {
            send(sender, pre().append(Component.text(m("cmd.diagAllOk"), NamedTextColor.GREEN)));
        }
    }

    private static final long VENTANA_IP_PRIVADA_MS = 30 * 60 * 1000L;

    private Component pintar(Diagnostico.Linea l) {
        NamedTextColor color = switch (l.nivel()) {
            case OK     -> NamedTextColor.GREEN;
            case NEUTRO -> NamedTextColor.GRAY;
            case AVISO  -> NamedTextColor.YELLOW;
            case FALLO  -> NamedTextColor.RED;
        };
        String marca = switch (l.nivel()) {
            case OK     -> "\u2714";
            case NEUTRO -> "\u2013";
            default     -> "\u2716";
        };
        String texto = l.detalle() == null ? "" : m(l.detalle());
        if (l.dato() != null) {
            texto = texto.isEmpty() ? l.dato() : texto.replace("{ms}", l.dato()).replace("{ip}", l.dato());
        }
        Component base = Component.text("  " + marca + " ", color)
                .append(Component.text(m(l.etiqueta()), NamedTextColor.GRAY));
        return texto.isEmpty() ? base : base.append(Component.text(": ", NamedTextColor.GRAY))
                .append(Component.text(texto, color));
    }

    private void sendHelp(CommandSender sender) {
        send(sender, pre().append(Component.text(m("cmd.helpTitle"), NamedTextColor.AQUA)));
        send(sender, help("key <license>", m("cmd.descKey")));
        send(sender, help("link",          m("cmd.descLink")));
        send(sender, help("stats",         m("cmd.descStats")));
        send(sender, help("doctor",        m("cmd.descDoctor")));
        send(sender, help("reload",        m("cmd.descReload")));
        send(sender, help("blacklist <player> [reason]", m("cmd.descBlacklist")));
        send(sender, help("unblacklist <player>",        m("cmd.descUnblacklist")));
        send(sender, help("whitelist <player> [time] [reason]", m("cmd.descWhitelist")));
        send(sender, help("unwhitelist <player>",               m("cmd.descUnwhitelist")));
        send(sender, help("alts <player>",                      m("cmd.descAlts")));
    }

    private void blacklist(CommandSender sender, String[] args, boolean remove) {
        if (!puedeModerar(sender)) { noPermission(sender); return; }
        if (args.length < 2 || args[1].isBlank()) {
            send(sender, pre().append(Component.text(
                    m(remove ? "cmd.usageUnblacklist" : "cmd.usageBlacklist"), NamedTextColor.YELLOW)));
            return;
        }
        String target = args[1];
        if (target.length() > 32) {
            send(sender, pre().append(Component.text(m("cmd.blacklistTooLong"), NamedTextColor.RED)));
            return;
        }
        String reason = (remove || args.length < 3) ? null
                : String.join(" ", java.util.Arrays.copyOfRange(args, 2, args.length));
        String actor = (sender instanceof net.md_5.bungee.api.connection.ProxiedPlayer pp) ? pp.getName() : "consola";
        if (sinFirma(sender)) return;
        send(sender, pre().append(Component.text(m("cmd.blacklistSending"), NamedTextColor.GRAY)));
        client.blacklistAsync(target, reason, actor, remove).thenAccept(r -> {
            if (r.ok() || (remove && r.code() == 409 && Boolean.TRUE.equals(r.global()))) {
                pintar(sender, resumirLista(r, remove, remove ? "cmd.unblacklistOk" : "cmd.blacklistOk",
                        target, null, this::m, System.currentTimeMillis()));
            } else {
                send(sender, pre().append(Component.text(m("cmd.blacklistFail"), NamedTextColor.RED)));
            }
        });
    }

    private void alts(CommandSender sender, String[] args) {
        if (!puedeModerar(sender)) { noPermission(sender); return; }
        if (args.length < 2 || args[1].isBlank()) {
            send(sender, pre().append(Component.text(m("cmd.usageAlts"), NamedTextColor.YELLOW)));
            return;
        }
        String target = args[1];
        if (target.length() > 32) {
            send(sender, pre().append(Component.text(m("cmd.blacklistTooLong"), NamedTextColor.RED)));
            return;
        }
        if (sinFirma(sender)) return;
        send(sender, pre().append(Component.text(m("cmd.blacklistSending"), NamedTextColor.GRAY)));
        client.altsAsync(target).thenAccept(r -> pintar(sender, resumirAlts(r, target, this::m, System.currentTimeMillis())));
    }

    private void pintar(CommandSender sender, ResumenLista res) {
        NamedTextColor color = switch (res.tono()) {
            case HECHO -> NamedTextColor.GREEN;
            case AVISO -> NamedTextColor.YELLOW;
            case FALLO -> NamedTextColor.RED;
        };
        send(sender, pre().append(Component.text(res.titular(), color)));
        for (String d : res.detalles()) {
            send(sender, pre().append(Component.text(d, NamedTextColor.GRAY)));
        }
    }

    static boolean pareceTiempo(String arg) {
        if (arg == null || arg.isEmpty()) return false;
        char c = arg.charAt(0);
        if (c >= '0' && c <= '9') return true;
        String s = arg.toLowerCase(Locale.ROOT);
        return s.equals("perma") || s.equals("permanent") || s.equals("permanente");
    }

    enum Tono { HECHO, AVISO, FALLO }

    record ResumenLista(Tono tono, String titular, List<String> detalles) {}

    static ResumenLista resumirLista(dev.flamingomg.jarvis.client.JarvisClient.RespuestaLista r, boolean remove,
                                     String claveOk, String objetivo, String ecoTiempo,
                                     java.util.function.UnaryOperator<String> tr, long ahoraMs) {
        List<String> detalles = new java.util.ArrayList<>(2);
        if (remove && r.code() == 409 && Boolean.TRUE.equals(r.global())) {
            return new ResumenLista(Tono.AVISO, tr.apply("cmd.networkBlock") + " " + objetivo, detalles);
        }
        if (Boolean.FALSE.equals(r.saved())) {
            return new ResumenLista(Tono.FALLO, tr.apply("cmd.notSaved") + " " + objetivo, detalles);
        }
        boolean nadaQueQuitar = remove && Boolean.FALSE.equals(r.found());
        boolean yaEstaba      = !remove && Boolean.TRUE.equals(r.already());
        String titular;
        if (nadaQueQuitar) {
            titular = tr.apply("cmd.notInList") + " " + objetivo;
        } else if (yaEstaba) {
            titular = tr.apply("cmd.alreadyInList") + " " + objetivo;
        } else {
            String eco = (r.expiresAt() == null && ecoTiempo != null && !ecoTiempo.isEmpty())
                    ? " (" + ecoTiempo + ")" : "";
            titular = tr.apply(claveOk) + " " + objetivo + eco;
        }
        Long caduca = r.expiresAt();
        if (!remove && caduca != null && caduca > 0) {
            detalles.add(tr.apply("cmd.expiresIn").replace("{t}", tiempoRelativo(caduca - ahoraMs)));
        }
        Integer ips = r.ipUnbanned();
        if (ips != null && ips > 0) {
            detalles.add(tr.apply("cmd.ipsLifted").replace("{n}", String.valueOf(ips)));
        }
        return new ResumenLista(nadaQueQuitar || yaEstaba ? Tono.AVISO : Tono.HECHO, titular, detalles);
    }

    static ResumenLista resumirAlts(dev.flamingomg.jarvis.client.JarvisClient.RespuestaAlts r, String objetivo,
                                    java.util.function.UnaryOperator<String> tr, long ahoraMs) {
        List<String> detalles = new java.util.ArrayList<>();
        if (!r.ok() || r.found() == null) {
            return new ResumenLista(Tono.FALLO, tr.apply("cmd.blacklistFail"), detalles);
        }
        String nombre = sinColor((r.name() == null || r.name().isBlank()) ? objetivo : r.name());
        if (!r.found()) {
            return new ResumenLista(Tono.AVISO, tr.apply("cmd.altsNotFound").replace("{player}", nombre), detalles);
        }
        if (Boolean.TRUE.equals(r.protegido())) {
            return new ResumenLista(Tono.AVISO, tr.apply("cmd.altsProtected").replace("{player}", nombre), detalles);
        }
        if (r.accounts().isEmpty()) {
            return new ResumenLista(Tono.HECHO, tr.apply("cmd.altsNone").replace("{player}", nombre), detalles);
        }
        for (dev.flamingomg.jarvis.client.JarvisClient.CuentaVinculada c : r.accounts()) {
            StringBuilder l = new StringBuilder(sinColor(c.name()));
            l.append(" · ").append(tr.apply("cmd.altsShared").replace("{n}", String.valueOf(c.shared())));
            if (c.together()) l.append(" · ").append(tr.apply("cmd.altsTogether"));
            if (c.lastSeen() != null && c.lastSeen() > 0) {
                l.append(" · ").append(tr.apply("cmd.altsSeen").replace("{t}", tiempoRelativo(ahoraMs - c.lastSeen())));
            }
            if (c.family()) l.append(" · ").append(tr.apply("cmd.altsFamily"));
            if (c.banned()) l.append(" · ").append(tr.apply("cmd.altsBanned"));
            detalles.add(l.toString());
        }
        return new ResumenLista(Tono.HECHO, tr.apply("cmd.altsTitle").replace("{player}", nombre), detalles);
    }

    static String sinColor(String s) { return s == null ? "" : s.replace("§", ""); }

    static String tiempoRelativo(long ms) {
        if (ms < 60_000L) return "<1m";
        long dias = ms / 86_400_000L;
        if (dias >= 1) return dias + "d";
        long horas = ms / 3_600_000L;
        if (horas >= 1) return horas + "h";
        return (ms / 60_000L) + "m";
    }

    private static final java.util.Set<String> SUB_JUGADOR =
            java.util.Set.of("blacklist", "unblacklist", "whitelist", "unwhitelist", "alts");

    private static final int TOPE_SUGERENCIAS = 50;

    static List<String> filtrarNombres(java.util.Collection<String> conectados, String prefijo) {
        if (conectados == null || conectados.isEmpty()) return List.of();
        String q = prefijo == null ? "" : prefijo.toLowerCase(Locale.ROOT);
        return conectados.stream()
                .filter(n -> n != null && !n.isEmpty())
                .filter(n -> n.toLowerCase(Locale.ROOT).startsWith(q))
                .distinct()
                .sorted(String.CASE_INSENSITIVE_ORDER)
                .limit(TOPE_SUGERENCIAS)
                .collect(Collectors.toList());
    }

    static boolean autocompletaJugador(String sub) {
        return sub != null && SUB_JUGADOR.contains(sub.toLowerCase(Locale.ROOT));
    }

    private void whitelist(CommandSender sender, String[] args, boolean remove) {
        if (!puedeModerar(sender)) { noPermission(sender); return; }
        if (args.length < 2 || args[1].isBlank()) {
            send(sender, pre().append(Component.text(
                    m(remove ? "cmd.usageUnwhitelist" : "cmd.usageWhitelist"), NamedTextColor.YELLOW)));
            return;
        }
        String target = args[1];
        if (target.length() > 32) {
            send(sender, pre().append(Component.text(m("cmd.blacklistTooLong"), NamedTextColor.RED)));
            return;
        }
        String time = null;
        int iMotivo = 2;
        if (!remove && args.length > 2 && pareceTiempo(args[2])) { time = args[2]; iMotivo = 3; }
        String reason = (remove || args.length <= iMotivo) ? null
                : String.join(" ", java.util.Arrays.copyOfRange(args, iMotivo, args.length));
        String actor = (sender instanceof net.md_5.bungee.api.connection.ProxiedPlayer pp) ? pp.getName() : "consola";
        if (sinFirma(sender)) return;
        send(sender, pre().append(Component.text(m("cmd.blacklistSending"), NamedTextColor.GRAY)));
        final String eco = time;
        client.whitelistAsync(target, time, reason, actor, remove).thenAccept(r -> {
            if (r.ok()) {
                pintar(sender, resumirLista(r, remove, remove ? "cmd.unwhitelistOk" : "cmd.whitelistOk",
                        target, eco, this::m, System.currentTimeMillis()));
            } else if (r.code() == 400) {
                send(sender, pre().append(Component.text(m("cmd.whitelistBadTime"), NamedTextColor.RED)));
            } else {
                send(sender, pre().append(Component.text(m("cmd.blacklistFail"), NamedTextColor.RED)));
            }
        });
    }

    @Override
    public Iterable<String> onTabComplete(CommandSender sender, String[] args) {
        if (args.length <= 1) {
            String q = args.length == 0 ? "" : args[0].toLowerCase(Locale.ROOT);
            return SUB.stream().filter(s -> s.startsWith(q)).collect(Collectors.toList());
        }
        if (args.length == 2 && autocompletaJugador(args[0]) && puedeModerar(sender)) {
            return filtrarNombres(net.md_5.bungee.api.ProxyServer.getInstance().getPlayers().stream()
                    .map(net.md_5.bungee.api.connection.ProxiedPlayer::getName)
                    .collect(Collectors.toList()), args[1]);
        }
        return List.of();
    }

    private static Component pre() {
        return Component.text("", NamedTextColor.AQUA, TextDecoration.BOLD);
    }

    private static Component kv(String label, String value) {
        return Component.text("  " + label + ": ", NamedTextColor.GRAY)
                .append(Component.text(value, NamedTextColor.WHITE));
    }

    private static Component help(String usage, String desc) {
        return Component.text("  /antivpn " + usage, NamedTextColor.WHITE)
                .append(Component.text(" - " + desc, NamedTextColor.DARK_GRAY));
    }

    private boolean puedeModerar(CommandSender sender) {
        return sender.hasPermission("jarvis.staff") || sender.hasPermission("jarvis.admin");
    }

    private void noPermission(CommandSender sender) {
        send(sender, pre().append(Component.text(m("cmd.noperm"), NamedTextColor.RED)));
    }

    private boolean sinFirma(CommandSender sender) {
        if (client.keyRejected()) {
            send(sender, pre().append(Component.text(m("cmd.keyrejected"), NamedTextColor.RED)));
            return true;
        }
        if (client.signer() == null || !client.signer().hasSecret()) {
            send(sender, pre().append(Component.text(m("cmd.notLinked"), NamedTextColor.RED)));
            return true;
        }
        return false;
    }

    private static boolean isBlank(String s) {
        return s == null || s.trim().isEmpty() || s.trim().equalsIgnoreCase("CHANGE_ME");
    }
}
