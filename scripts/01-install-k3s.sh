#!/bin/bash
set -euo pipefail

echo "=== Installing K3s (lightweight Kubernetes) ==="

# Install K3s without traefik (keeps it minimal)
curl -sfL https://get.k3s.io | INSTALL_K3S_EXEC="--disable=traefik" sh -

# Wait for K3s to be ready
echo "Waiting for K3s to be ready..."
until kubectl get nodes 2>/dev/null | grep -q "Ready"; do
    sleep 2
done

# Set up kubeconfig for non-root usage
mkdir -p ~/.kube
sudo cp /etc/rancher/k3s/k3s.yaml ~/.kube/config
sudo chown $(id -u):$(id -g) ~/.kube/config
export KUBECONFIG=~/.kube/config

echo "✓ K3s installed and running"
kubectl get nodes
echo ""
echo "=== Creating mock-workloads namespace ==="
kubectl create namespace mock-workloads --dry-run=client -o yaml | kubectl apply -f -
echo "✓ Namespace ready"
