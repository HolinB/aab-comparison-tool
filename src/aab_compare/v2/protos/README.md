# Pinned Android protobuf definitions

These source files are copied unchanged from the verified Bundletool 1.18.3
release JAR. `sources.json` records the release URL, JAR SHA-256, bundled
`aapt2-proto` version, every source SHA-256, compiler version, and descriptor
SHA-256. `schemas.pb` is the checked-in generated `FileDescriptorSet` used by
the runtime; analysis does not download schemas or invoke protoc.

Format reference: https://developer.android.com/guide/app-bundle/app-bundle-format

Bundletool source: https://github.com/google/bundletool/tree/1.18.3/src/main/proto

Reproduce with **libprotoc 29.3**, from this directory:

```sh
protoc -I. --include_imports --descriptor_set_out=schemas.pb \
  Resources.proto config.proto files.proto runtime_enabled_sdk_config.proto \
  app_dependencies.proto
```

The output must match `descriptor_sha256` in `sources.json`. Inputs are ordered
intentionally; protobuf imports are included. The parser verifies the descriptor
hash before loading it. Updating the schema requires updating its provenance
manifest and rule/profile compatibility as well.

AAPT2 and Bundletool definitions are licensed under Apache License 2.0; see
`LICENSE-APACHE-2.0.txt` and retained source notices. `google/protobuf/wrappers.proto`
retains its Google copyright, BSD redistribution conditions and disclaimer in
the source file. The generated descriptor derives from these definitions.
