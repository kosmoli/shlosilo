/* Z6 link probe main — deliberately NO allocator support anywhere. */
extern void z6_probe_run(void);
extern void z6_clsag_verify_probe_run(void);

int main(void) {
    z6_probe_run();
    z6_clsag_verify_probe_run();
    return 0;
}
