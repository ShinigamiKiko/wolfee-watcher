// Command bootstrap initializes durable watch baselines before a rolling upgrade.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"strings"

	"github.com/wolfee-watcher/forensic-watcher/internal/fswatch"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

func main() {
	kubeconfig := flag.String("kubeconfig", "", "Kubernetes configuration path")
	root := flag.String("containerd-root", "/var/lib/containerd", "containerd root")
	flag.Parse()
	node, dir := os.Getenv("NODE_NAME"), os.Getenv("FORENSIC_STATE_DIR")
	if node == "" || dir == "" || *kubeconfig == "" || flag.NArg() == 0 { log.Fatal("NODE_NAME, FORENSIC_STATE_DIR, -kubeconfig and namespace/pod arguments are required") }
	cfg, err := clientcmd.BuildConfigFromFlags("", *kubeconfig)
	if err != nil { log.Fatal(err) }
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil { log.Fatal(err) }
	w := fswatch.New(node, *root, nil, client)
	if err := w.Restore(); err != nil { log.Fatal(err) }
	for _, key := range flag.Args() {
		parts := strings.Split(key, "/")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" { log.Fatalf("invalid watch %q", key) }
		if err := w.StartWatch(context.Background(), parts[0], parts[1]); err != nil { log.Fatal(err) }
	}
}
