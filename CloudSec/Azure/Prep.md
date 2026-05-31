
# What is Azure?

Azure is cloud computing platform by Microsoft, which allows to build, deploy and manage a wide range of cloud services though various datacenters across global regions in diffrent availablity zones.

There are different categories of services like - Compute, Storage, Network, Database, AI ML, Security, Identity and Monitoring

These services works on 3 models ie PAAS, IAAS and SAAS, which differs in terms of shared responsibliy of Microsoft and Customer. 

The IAAS will include shared responsiblity from physical infrastructure to everthing above that
The PAAS will include shared responsiblity for OS, Network and application configuration and above
The SAAS will include shared responsiblity of information and Authorization

Cloud can be Public, Private or Hybrid depending upong the need of organization.

*********************************************************************************************************
# Compute

![alt text](image.png)

## Virtual Machine (VM)

### VM Configuration

1. VM Size

- General Purpose: These have balanced CPU-to-memory ratio and are Ideal for low to medium traffic web servers.

- Compute Optimised: These have high CPU-to-memory ratio and are Ideal for medium traffice web servers.

- Memory Optimised: These offer a high memory-to-CPU ratio that is great for relational database servers.

- Storage Optimised:These offer high disk throughput and IO, ideal for Big Data and large transactional databases.

2. OS 

- Windows/Linux: Pick the appropriate OS image (Windows/Linux).

3. Storage

- Managed Disks: Managed Disks handles Azure Storage account creation and management in the background for you, and ensures that you don't have to worry about the scalability limits of the storage account. You specify the disk size and the performance tier (Standard or Premium), and Azure creates and manages the disk.

Note - you cannot use simple disks (unmanaged disks) directly when creating an Azure VM now. managed disks are the recommended and default option for virtual machine disks.

- Elastic SAN : An alternative is to use Azure Elastic SAN as the storage for your virtual machine (VM). With Elastic SAN, you can consolidate the storage for all your workloads into a single storage back end. Elastic SAN can be more cost effective if you have many large-scale, I/O-intensive workloads and top-tier databases

4. Availablity

- Availablity Zones: Availability zones guarantee virtual machine connectivity to at least one instance at least 99.99% of the time when you have two or more instances deployed across two or more Availability Zones in the same Azure region.

- Virtual Machine Scale Sets: Azure Virtual Machine Scale Sets let you create and manage a group of load balanced virtual machines (VM) instances. The number of VM instances can automatically increase or decrease in response to demand or a defined schedule. It can be attached with either (Layer 4 load balancer) Azure Load balancer or (Layer 7 LB) Application Gateway

### Best Pactices

Best Practices for Azure Virtual Machines (VMs), covering performance, security, availability, cost, operations, and scalability:

- Use `Managed Identity` instead of embedding credentials in code for accessing other Azure services.
- Apply `Network Security Groups (NSGs)` to restrict inbound/outbound traffic
- Use `Azure Firewall` or `Application Gateway with WAF` (Web Application Firewall) for enhanced protection
- Enable `Disk Encryption` using `Azure Disk Encryption (ADE)` or Server-Side Encryption (SSE).
- Use `Just-In-Time (JIT) VM Access` to limit exposure of management ports (e.g., RDP, SSH)
- Disable password-based authentication and enforce SSH Key Authentication for Linux VMs
- Keep the VM OS and installed software up-to-date with `automatic OS patching`
- Implement Antimalware solutions (e.g., Microsoft Defender for Cloud).
- Use `Azure Policy` to enforce security compliance and standards.
- Place VMs in an Availability Set or Availability Zones for redundancy
- Use `Azure Load Balancer` or `Application Gateway` to distribute traffic and improve resilience.
- Implement regular VM Backups using `Azure Backup service`
- Select the appropriate VM size/series based on workload (e.g., compute-intensive, memory-intensive).
- Monitor VM performance using `Azure Monitor` & Insights and adjust sizing (Vertical Scaling) when necessary.
- Use `Azure Reserved Instances (RI)` or `Spot VMs` for long-running workloads to save up to 72%
- Use `Azure Advisor` to receive cost-saving recommendations.
- Tag VMs with meaningful tags (e.g., Environment, Owner, Project) for easy resource management.
- Use ARM templates or Terraform for Infrastructure as Code (IaC) to ensure consistency and repeatability.
- Configure VPN Gateway or ExpressRoute for secure hybrid connectivity if needed.
- Monitor network traffic using `Azure Network Watcher`.
- Use `VM Scale Sets (VMSS)` for automatic scaling of multiple identical VMs.


## App Service

Azure App Service is a platform that lets you run web applications, mobile back ends, and RESTful APIs without worrying about managing the underlying infrastructure. Think of it as a powerful web hosting service that takes care of all the heavy lifting for you, so can focus on creating great applications.

## Azure Functions

Azure Functions is a serverless solution that allows you to build robust apps while using less code, and with less infrastructure and lower costs. Instead of worrying about deploying and maintaining servers, you can use the cloud infrastructure to provide all the up-to-date resources needed to keep your applications running.

For example - you want to run certian operation on a database in every 2 hr

## Container Instances

Containers are becoming the preferred way to package, deploy, and manage cloud applications. Azure Container Instances offers the fastest and simplest way to run Linux or Windows containers in Azure, without having to manage any virtual machines and without having to adopt a higher-level service.

*********************************************************************************************************
# Storage

## Managed Disk (block-level storage volumes)

Azure managed disks are block-level storage volumes managed by Azure and used with Azure Virtual Machines. Managed disks are like physical disks in an on-premises server, but they're virtualized. With managed disks, you only have to specify the disk type and the disk size, then provision the disk. After you provision the disk, Azure handles the rest.

There are five types of managed disks: 
- Ultra Disks
- Premium solid-state drives (SSD) v2
- Premium SSD
- Standard SSD,
- Standard hard disk drives (HDD). 

## Elastic SAN

An alternative to managed Disk is to use Azure Elastic SAN as the storage for your virtual machine (VM). With Elastic SAN, you can consolidate the storage for all your workloads into a single storage back end. Elastic SAN can be more cost effective if you have many large-scale, I/O-intensive workloads and top-tier databases

## Blob

Azure Blob Storage is Microsoft's object storage solution for the cloud. Blob Storage is optimized for storing massive amounts of `unstructured data`. Unstructured data is data that doesn't adhere to a particular data model or definition, such as text or binary data.

Users or client applications can access objects in Blob Storage via HTTP/HTTPS, from anywhere in the world
Clients can also securely connect to Blob Storage by using SSH File Transfer Protocol (SFTP) and mount Blob Storage containers by using the Network File System (NFS) 3.0 protocol.

Blob Storage is designed for:

- Serving images or documents directly to a browser.
- Storing files for distributed access.
- Streaming video and audio.
- Writing to log files.
- Storing data for backup and restore, disaster recovery, and archiving.
- Storing data for analysis by an on-premises or Azure-hosted service.

## File

Azure Files offers fully managed file shares in the cloud that are accessible via the industry standard Server Message Block (SMB) protocol, Network File System (NFS) protocol, and Azure Files REST API. Azure file shares can be mounted concurrently by cloud or on-premises deployments. SMB Azure file shares are accessible from Windows, Linux, and macOS clients. NFS Azure file shares are accessible from Linux clients. Additionally, SMB Azure file shares can be cached on Windows servers with `Azure File Sync` for fast access near where the data is being used

Why File when we already have blob?

Azure Files is needed over Azure Blob because Files offers a fully managed SMB file share and NFS file system for cloud-native and on-premises applications, allowing for direct mounting and shared access via standard protocols. Blob storage, conversely, is designed for unstructured data like images, videos, and logs, accessed via REST API and HTTP/HTTPS, which is not suitable for shared file access or applications requiring direct file system operations. 

## Data Lake

Azure Data Lake Storage is a set of capabilities dedicated to big data analytics, built on `Azure Blob Storage.`

*********************************************************************************************************
# Database Storage

## Relational DB - SQL DB

A fully managed, intelligent, and scalable relational database service built on the latest stable version of Microsoft SQL Server.

## Azure Database for MySQL, PostgreSQL, and MariaDB

Fully managed relational database services for open-source database engines, offering flexibility and scalability for various applications.

## NoSQL DB - Cosmos DB and Table

`Azure Cosmos DB`: A globally distributed, multi-model database service that supports various APIs like SQL (Core), MongoDB, Cassandra, Gremlin, and Table. It provides low-latency access and high availability for mission-critical applications.

`Azure Table Storage`: A NoSQL key-value store suitable for storing large amounts of structured, non-relational data, offering cost-effective and scalable storage.

## In-Memory DB - Azure Cache for Redis

A fully managed, in-memory data store based on the popular open-source Redis, used for caching, session management, and real-time analytics to improve application performance.



*********************************************************************************************************
# Network

## Virtual Network (VNet)

An Azure Virtual Network (VNet) is the fundamental building block of networking in Azure, similar to an on-premises LAN.

It is a logical isolation of the Azure cloud dedicated to your subscription, where you can securely run VMs, containers, PaaS services, and other resources while controlling traffic flow.

Key Capabilities

- VNets are isolated from one another by default.
- Can create multiple VNets in same or different regions



## Network Security Group


## Load Balancer

## Application Gateway

## Traffic Manager

## VPN Gateway

## Expressroute

## Firewall

## Bastion

## Private Link

## Front Door

## Network Watcher

## CDN

## Service Endpoint

## DNS

## WAF



*********************************************************************************************************
# Access Control and Indenity

*********************************************************************************************************
# Security

*********************************************************************************************************
# Monitoring
