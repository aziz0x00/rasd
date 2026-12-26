// The smallest display there is: one output without a screen, which one window fills. When that closes,
// it ends. Only demo.py uses it, to photograph Ghostty: display width height scale command...
#define WLR_USE_UNSTABLE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include <wayland-server-core.h>
#include <wlr/backend.h>
#include <wlr/backend/headless.h>
#include <wlr/render/allocator.h>
#include <wlr/render/wlr_renderer.h>
#include <wlr/types/wlr_compositor.h>
#include <wlr/types/wlr_subcompositor.h>
#include <wlr/types/wlr_data_device.h>
#include <wlr/types/wlr_output.h>
#include <wlr/types/wlr_output_layout.h>
#include <wlr/types/wlr_scene.h>
#include <wlr/types/wlr_screencopy_v1.h>
#include <wlr/types/wlr_xdg_output_v1.h>
#include <wlr/types/wlr_viewporter.h>
#include <wlr/types/wlr_fractional_scale_v1.h>
#include <wlr/types/wlr_seat.h>
#include <wlr/types/wlr_keyboard.h>
#include <wlr/interfaces/wlr_keyboard.h>
#include <xkbcommon/xkbcommon.h>
#include <wlr/types/wlr_xdg_shell.h>
#include <wlr/util/log.h>

static struct wlr_scene *scene;
static struct wlr_scene_output *shown;
static struct wlr_output *out;
static struct wl_display *display;
static struct wlr_seat *seat;
static struct wlr_keyboard keyboard;
static const struct wlr_keyboard_impl keys = {.name = "none"};

static void frame(struct wl_listener *l, void *d) {
    wlr_scene_output_commit(shown, NULL);
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    wlr_scene_output_send_frame_done(shown, &now);
}
struct win { struct wlr_xdg_toplevel *t; struct wl_listener commit, map, gone; };
static void commit(struct wl_listener *l, void *d) {
    struct win *w = wl_container_of(l, w, commit);
    if (!w->t->base->initial_commit) return;
    int width, height;
    wlr_output_effective_resolution(out, &width, &height);
    wlr_xdg_toplevel_set_size(w->t, width, height);
    wlr_xdg_toplevel_set_fullscreen(w->t, true);
    wlr_xdg_toplevel_set_activated(w->t, true);
}
static void map(struct wl_listener *l, void *d) {
    struct win *w = wl_container_of(l, w, map);
    wlr_seat_keyboard_notify_enter(seat, w->t->base->surface, NULL, 0, &keyboard.modifiers);
}
static void gone(struct wl_listener *l, void *d) {
    struct win *w = wl_container_of(l, w, gone);
    wl_list_remove(&w->commit.link); wl_list_remove(&w->map.link); wl_list_remove(&w->gone.link);
    free(w);
    wl_display_terminate(display);
}
static void toplevel(struct wl_listener *l, void *d) {
    struct win *w = calloc(1, sizeof *w);
    w->t = d;
    wlr_scene_xdg_surface_create(&scene->tree, w->t->base);
    w->commit.notify = commit; wl_signal_add(&w->t->base->surface->events.commit, &w->commit);
    w->map.notify = map; wl_signal_add(&w->t->base->surface->events.map, &w->map);
    w->gone.notify = gone; wl_signal_add(&w->t->events.destroy, &w->gone);
}
int main(int argc, char **argv) {
    int width = atoi(argv[1]), height = atoi(argv[2]);
    float scale = atof(argv[3]);
    wlr_log_init(WLR_ERROR, NULL);
    struct wl_display *d = display = wl_display_create();
    struct wlr_backend *b = wlr_headless_backend_create(wl_display_get_event_loop(d));
    struct wlr_renderer *r = wlr_renderer_autocreate(b);
    wlr_renderer_init_wl_display(r, d);
    struct wlr_allocator *a = wlr_allocator_autocreate(b, r);
    wlr_compositor_create(d, 6, r);
    wlr_subcompositor_create(d);
    wlr_data_device_manager_create(d);
    wlr_viewporter_create(d);
    wlr_fractional_scale_manager_v1_create(d, 1);
    wlr_screencopy_manager_v1_create(d);
    seat = wlr_seat_create(d, "seat0");
    wlr_keyboard_init(&keyboard, &keys, "none");
    struct xkb_context *x = xkb_context_new(0);
    wlr_keyboard_set_keymap(&keyboard, xkb_keymap_new_from_names(x, NULL, 0));
    wlr_seat_set_keyboard(seat, &keyboard);
    wlr_seat_set_capabilities(seat, WL_SEAT_CAPABILITY_KEYBOARD);
    scene = wlr_scene_create();
    struct wlr_output_layout *layout = wlr_output_layout_create(d);
    wlr_xdg_output_manager_v1_create(d, layout);
    out = wlr_headless_add_output(b, width, height);
    wlr_output_init_render(out, a, r);
    struct wlr_output_state s;
    wlr_output_state_init(&s);
    wlr_output_state_set_enabled(&s, true);
    wlr_output_state_set_custom_mode(&s, width, height, 0);
    wlr_output_state_set_scale(&s, scale);
    wlr_output_commit_state(out, &s);
    wlr_output_create_global(out, d);
    struct wlr_output_layout_output *lo = wlr_output_layout_add_auto(layout, out);
    shown = wlr_scene_output_create(scene, out);
    wlr_scene_output_layout_add_output(wlr_scene_attach_output_layout(scene, layout), lo, shown);
    static struct wl_listener f = {.notify = frame}, t = {.notify = toplevel};
    wl_signal_add(&out->events.frame, &f);
    struct wlr_xdg_shell *shell = wlr_xdg_shell_create(d, 5);
    wl_signal_add(&shell->events.new_toplevel, &t);
    const char *name = wl_display_add_socket_auto(d);
    wlr_backend_start(b);
    printf("%s\n", name); fflush(stdout);
    signal(SIGCHLD, SIG_IGN);
    setenv("WAYLAND_DISPLAY", name, 1);
    if (fork() == 0) { execvp(argv[4], argv + 4); _exit(1); }
    wl_display_run(d);
}
