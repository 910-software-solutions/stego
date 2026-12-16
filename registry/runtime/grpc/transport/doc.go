// Package transport is the gRPC transport runtime of the grpc-application and grpc-processes components: the server
// with TLS 1.3 from the files of STEGO_GRPC_TLS_CERT and STEGO_GRPC_TLS_KEY, the bearer verification of every call
// through the Authenticate that the caller gives, the admission and message limits, the unary deadline, the stream
// lifetime and input and output timeouts, and the error and panic isolation; the registration hooks of the 1.x
// factory (PrepareRegistrar, OnClose and the resource-version and cleanup metadata), which only the hand-written
// application of a grpc-processes process calls; the checked protobuf timestamp conversion of the generated response
// mappings; and the stream header check of a client. It is the same for every service, so it lives in the runtime
// library (ST-STD-RUNTIME-R05). What varies stays generated: the server of grpc-application, which registers only the
// generated servers of the declared methods, and the process of grpc-processes, which gives New the verifier of the
// service. It is a library, not a framework: the application calls its functions, and it calls back only into the
// Authenticate, the registration and the options that the caller gives.
package transport
