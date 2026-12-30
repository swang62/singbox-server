data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_ami" "debian" {
  owners      = ["136693071363"]
  most_recent = true
  name_regex  = "^debian-13-amd64-[0-9]{8}-[0-9]+$"

  filter {
    name   = "name"
    values = ["debian-13-amd64-*"]
  }
}

resource "aws_vpc" "instance" {
  cidr_block                       = "10.42.0.0/16"
  assign_generated_ipv6_cidr_block = true

  tags = {
    Name = "${var.instance_name}-vpc"
  }
}

resource "aws_internet_gateway" "instance" {
  vpc_id = aws_vpc.instance.id

  tags = {
    Name = "${var.instance_name}-igw"
  }
}

resource "aws_subnet" "instance" {
  vpc_id                  = aws_vpc.instance.id
  cidr_block              = cidrsubnet(aws_vpc.instance.cidr_block, 8, 0)
  ipv6_cidr_block         = cidrsubnet(aws_vpc.instance.ipv6_cidr_block, 8, 0)
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = true

  tags = {
    Name = "${var.instance_name}-subnet"
  }
}

resource "aws_route_table" "instance" {
  vpc_id = aws_vpc.instance.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.instance.id
  }

  route {
    ipv6_cidr_block = "::/0"
    gateway_id      = aws_internet_gateway.instance.id
  }

  tags = {
    Name = "${var.instance_name}-route-table"
  }
}

resource "aws_route_table_association" "instance" {
  subnet_id      = aws_subnet.instance.id
  route_table_id = aws_route_table.instance.id
}

resource "aws_key_pair" "instance" {
  key_name   = "${var.instance_name}-${var.aws_region}"
  public_key = file(pathexpand(var.ssh_public_key_path))

  tags = {
    Name = "${var.instance_name}-key"
  }
}

resource "aws_security_group" "instance" {
  name        = "${var.instance_name}-sg"
  description = "SSH, HTTPS and proxy access for ${var.instance_name}"
  vpc_id      = aws_vpc.instance.id

  ingress {
    description      = "SSH"
    from_port        = 22
    to_port          = 22
    protocol         = "tcp"
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = ["::/0"]
  }

  ingress {
    description      = "HTTPS"
    from_port        = 443
    to_port          = 443
    protocol         = "tcp"
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = ["::/0"]
  }

  dynamic "ingress" {
    for_each = toset(var.proxy_tcp_ports)

    content {
      description      = "Proxy TCP ${ingress.value}"
      from_port        = ingress.value
      to_port          = ingress.value
      protocol         = "tcp"
      cidr_blocks      = ["0.0.0.0/0"]
      ipv6_cidr_blocks = ["::/0"]
    }
  }

  dynamic "ingress" {
    for_each = toset(var.proxy_udp_ports)

    content {
      description      = "Proxy UDP ${ingress.value}"
      from_port        = ingress.value
      to_port          = ingress.value
      protocol         = "udp"
      cidr_blocks      = ["0.0.0.0/0"]
      ipv6_cidr_blocks = ["::/0"]
    }
  }

  egress {
    from_port        = 0
    to_port          = 0
    protocol         = "-1"
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = ["::/0"]
  }

  tags = {
    Name = "${var.instance_name}-sg"
  }
}

resource "aws_instance" "instance" {
  ami                         = data.aws_ami.debian.id
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.instance.id
  vpc_security_group_ids      = [aws_security_group.instance.id]
  key_name                    = aws_key_pair.instance.key_name
  associate_public_ip_address = true
  ipv6_address_count          = 1

  credit_specification {
    cpu_credits = "unlimited"
  }

  root_block_device {
    volume_size           = 10
    volume_type           = "gp3"
    delete_on_termination = true
  }

  tags = {
    Name = var.instance_name
  }

  lifecycle {
    ignore_changes = [ami, associate_public_ip_address, private_ip, ipv6_address_count, ipv6_addresses]
  }
}
