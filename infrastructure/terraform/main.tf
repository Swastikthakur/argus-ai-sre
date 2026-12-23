# Optional, local-cluster-only namespace and quota. Does not purchase infrastructure.
terraform {
  required_providers {
    kubernetes = { source = "hashicorp/kubernetes", version = "~> 2.36" }
  }
}
variable "kubeconfig" { type = string; default = "~/.kube/config" }
provider "kubernetes" { config_path = pathexpand(var.kubeconfig) }
resource "kubernetes_namespace_v1" "argus" {
  metadata { name = "argus-lab" }
}
resource "kubernetes_resource_quota_v1" "argus" {
  metadata { name = "argus-budget"; namespace = kubernetes_namespace_v1.argus.metadata[0].name }
  spec {
    hard = { "requests.cpu" = "2", "requests.memory" = "4Gi", "limits.cpu" = "8", "limits.memory" = "8Gi", "pods" = "20" }
  }
}
