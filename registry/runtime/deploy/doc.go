// Package deploy is the renderer runtime of the kubernetes-service component: it renders the checked resource list of
// one generated workload of a service for one target, with the image digest, the namespace, the file group, the
// external endpoint bindings, the image pull Secrets, an existing account, the configuration digest, the scope and
// the owner labels, and gives a controller the same resources as objects with their API collection paths. It is the
// same for every service, so it lives in the runtime library (ST-STD-RUNTIME-R05). What varies stays generated: the
// deploy package of a service embeds the manifest templates of its declared workloads, names them in a Manifests, and
// gives Render, Resources and RenderCommand that Manifests. It is a library, not a framework: it reads no file and
// makes no network request, and it calls back only into the render extensions of the Manifests that the caller gives.
package deploy
