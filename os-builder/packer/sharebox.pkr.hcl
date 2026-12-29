packer {
  required_plugins {
    qemu = {
      version = ">= 1.1.0"
      source  = "github.com/hashicorp/qemu"
    }
  }
}

variable "iso_path" {
  type    = string
  default = "../vasuki-os-ubuntu-24.04-amd64.iso"
}

source "qemu" "vasuki" {
  iso_url          = var.iso_path
  iso_checksum     = "none"
  output_directory = "output-vasuki"
  vm_name          = "vasuki-os.qcow2"
  format           = "qcow2"
  disk_size        = "20G"
  cpus             = 2
  memory           = 4096
  accelerator      = "kvm"
  headless         = true
  shutdown_command = "sudo systemctl poweroff"
  ssh_username     = "vasuki"
  ssh_password     = "vasuki"
  ssh_timeout      = "25m"
}

build {
  sources = ["source.qemu.vasuki"]

  provisioner "shell" {
    inline = [
      "echo 'Vasuki OS VM image build complete.'"
    ]
  }
}
