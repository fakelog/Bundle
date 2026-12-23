extern int bundle_sdk_seed(void);
int bundle_sdk_answer(void) { return bundle_sdk_seed() + 1; }
