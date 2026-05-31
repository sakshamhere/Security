
Learning resources

https://www.youtube.com/watch?v=wodLpta-hoQ&list=PLdpzxOOAlwvLjb0vTD9BXLOwwLD_GWCmC&index=2
https://github.com/iam-veeramalla/Docker-Zero-to-Hero




**Distroless images - Best for security**

https://www.youtube.com/watch?v=yyJrZgoNal0&list=PLdpzxOOAlwvLjb0vTD9BXLOwwLD_GWCmC&index=4

this will not have unrequired packages like find, curl, etc...this will not allow os level exploitations


JIRA - track tasks


# Bind Mount and Volumes

Bind mount simply binds a folder from container to host

Volumes are much better, you can have a volumne in host , or some external place like ec2, s3 etc


# Docker Network

"Bridge Network"
By default container talk to host by bridge network "Veth" ie 'docker0'

containr has diffrent subnet and host has diffrent, and both can communicate via a virtual eth (veth) is a bridge network

"Host Network"

In this case container will use same network as your host, which mean whoever has access to host will directly has access to container as well, but this is not secure

"Overlay networking"

It is suitable for k8 and container orchestrations (COE)
